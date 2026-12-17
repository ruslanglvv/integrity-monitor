import { hostname } from 'node:os';
import { mkdir, readFile, readdir, rename, writeFile } from 'node:fs/promises';
import { basename, dirname, join } from 'node:path';
import { createPublicKey } from 'node:crypto';
import { canonicalize, sha256 } from './canonical.mjs';
import { keyIdOf, signBytes, verifyBytes } from './keys.mjs';
import { normalizePolicy } from './policy.mjs';
import { diffMaps } from './diff.mjs';

export const BASELINE_FORMAT = 'imon-baseline/2';
export const PROPOSAL_FORMAT = 'imon-proposal/2';
// Domain separation: a signature over a baseline can never be replayed as a
// signature over some other kind of document.
const SIGNING_CONTEXT = 'imon baseline signature v2\n';

const HEX64 = /^[0-9a-f]{64}$/;
const TYPES = new Set(['file', 'dir', 'symlink', 'other']);

export class BaselineError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

function bodyOf(doc) {
  const { signature, ...body } = doc;
  return body;
}

export function digestOf(doc) {
  return sha256(canonicalize(bodyOf(doc)));
}

function validateEntries(entries) {
  if (!entries || typeof entries !== 'object' || Array.isArray(entries)) {
    throw new BaselineError('format', 'Baseline "entries" must be an object.');
  }
  for (const [path, entry] of Object.entries(entries)) {
    if (!path.startsWith('/')) throw new BaselineError('format', `Entry path "${path}" is not absolute.`);
    if (!entry || !TYPES.has(entry.type) || !/^[0-7]{4}$/.test(entry.mode) ||
        !Number.isInteger(entry.uid) || !Number.isInteger(entry.gid)) {
      throw new BaselineError('format', `Malformed entry for "${path}".`);
    }
    if (entry.type === 'file' && !HEX64.test(entry.sha256 ?? '')) {
      throw new BaselineError('format', `Invalid SHA-256 digest for "${path}".`);
    }
  }
}

// Verifies a parsed baseline document against the trust anchor (public key).
// Throws BaselineError with code: format | key | signature.
export function verifyBaseline(doc, publicKey) {
  if (!doc || doc.format !== BASELINE_FORMAT) {
    throw new BaselineError('format', `Not an ${BASELINE_FORMAT} document.`);
  }
  if (!Number.isInteger(doc.seq) || doc.seq < 1) throw new BaselineError('format', 'Invalid sequence number.');
  const signature = doc.signature;
  if (!signature || signature.alg !== 'ed25519' || typeof signature.value !== 'string') {
    throw new BaselineError('signature', 'Baseline is not signed.');
  }
  const expectedKey = keyIdOf(publicKey);
  if (signature.keyId !== expectedKey) {
    throw new BaselineError('key', `Signed by unknown key ${signature.keyId}; trusted key is ${expectedKey}.`);
  }
  const bytes = Buffer.from(SIGNING_CONTEXT + canonicalize(bodyOf(doc)));
  if (!verifyBytes(publicKey, bytes, signature.value)) {
    throw new BaselineError('signature', 'Signature does not match the baseline contents (tampered).');
  }
  validateEntries(doc.entries);
  normalizePolicy(doc.policy);
  return { doc, digest: digestOf(doc) };
}

export async function loadVerifiedBaseline(path, publicKey) {
  let doc;
  try {
    doc = JSON.parse(await readFile(path, 'utf8'));
  } catch (error) {
    if (error.code === 'ENOENT') throw new BaselineError('missing', `Baseline not found: ${path}`);
    throw new BaselineError('format', `Baseline is not valid JSON: ${error.message}`);
  }
  return verifyBaseline(doc, publicKey);
}

export function entriesMap(doc) {
  return new Map(Object.entries(doc.entries));
}

// A proposal is an unsigned "next baseline" produced on the monitored host.
// The signing key never has to touch that host: the proposal is carried to
// the administrator, reviewed, and signed elsewhere.
export function buildProposal({ parent, parentDigest, policy, entries, note }) {
  return {
    format: PROPOSAL_FORMAT,
    parentSeq: parent ? parent.seq : 0,
    parentDigest: parent ? parentDigest : null,
    createdAt: new Date().toISOString(),
    host: hostname(),
    note: note ?? '',
    policy: normalizePolicy(policy),
    entries: Object.fromEntries([...entries].sort(([a], [b]) => (a < b ? -1 : Number(a > b)))),
  };
}

export function signProposal(proposal, privateKey, { approvedBy } = {}) {
  if (proposal?.format !== PROPOSAL_FORMAT) throw new BaselineError('format', 'Not a baseline proposal.');
  validateEntries(proposal.entries);
  const publicKey = createPublicKey(privateKey);
  const body = {
    format: BASELINE_FORMAT,
    seq: proposal.parentSeq + 1,
    parent: proposal.parentDigest,
    createdAt: new Date().toISOString(),
    host: proposal.host,
    note: proposal.note,
    approvedBy: approvedBy ?? undefined,
    policy: normalizePolicy(proposal.policy),
    entries: proposal.entries,
  };
  const value = signBytes(privateKey, Buffer.from(SIGNING_CONTEXT + canonicalize(body)));
  return { ...body, signature: { alg: 'ed25519', keyId: keyIdOf(publicKey), value } };
}

// Compares a proposal with its parent baseline, computed by the signer itself
// rather than trusting anything the (possibly compromised) host claims.
export function proposalChanges(parentDoc, proposal) {
  const before = parentDoc ? entriesMap(parentDoc) : new Map();
  return diffMaps(before, new Map(Object.entries(proposal.entries)));
}

// Atomic install: write a temp file then rename over the old baseline, so the
// agent never reads a half-written file. The previous version is archived.
export async function installBaseline(path, doc) {
  const directory = dirname(path);
  await mkdir(directory, { recursive: true });
  try {
    const previous = JSON.parse(await readFile(path, 'utf8'));
    if (Number.isInteger(previous?.seq)) {
      const history = join(directory, 'history');
      await mkdir(history, { recursive: true });
      const archived = join(history, `${basename(path, '.json')}.${String(previous.seq).padStart(6, '0')}.json`);
      await writeFile(archived, JSON.stringify(previous, null, 2) + '\n');
    }
  } catch (error) {
    if (error.code !== 'ENOENT' && !(error instanceof SyntaxError)) throw error;
  }
  const temporary = join(directory, `.${basename(path)}.${process.pid}.tmp`);
  await writeFile(temporary, JSON.stringify(doc, null, 2) + '\n', { mode: 0o644 });
  await rename(temporary, path);
}

// Verifies every archived baseline plus the current one as a hash chain:
// each version must be correctly signed and point at the digest of its parent.
export async function verifyChain(path, publicKey) {
  const directory = join(dirname(path), 'history');
  const prefix = `${basename(path, '.json')}.`;
  let names = [];
  try {
    names = (await readdir(directory)).filter((name) => name.startsWith(prefix) && name.endsWith('.json')).sort();
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
  }
  const docs = [];
  for (const name of names) {
    docs.push({ source: join(directory, name), ...verifyBaseline(JSON.parse(await readFile(join(directory, name), 'utf8')), publicKey) });
  }
  docs.push({ source: path, ...(await loadVerifiedBaseline(path, publicKey)) });

  const problems = [];
  for (let i = 1; i < docs.length; i += 1) {
    const previous = docs[i - 1];
    const current = docs[i];
    if (current.doc.seq !== previous.doc.seq + 1) {
      problems.push(`gap: seq ${previous.doc.seq} is followed by seq ${current.doc.seq}`);
    }
    if (current.doc.parent !== previous.digest) {
      problems.push(`seq ${current.doc.seq} does not point at the digest of seq ${previous.doc.seq}`);
    }
  }
  if (docs[0].doc.seq === 1 && docs[0].doc.parent !== null) problems.push('seq 1 must have no parent');
  return { versions: docs.map(({ source, doc, digest }) => ({ source, seq: doc.seq, digest, createdAt: doc.createdAt, note: doc.note })), problems };
}
