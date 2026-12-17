import assert from 'node:assert/strict';
import { createPublicKey } from 'node:crypto';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { test } from 'node:test';
import { canonicalize } from '../src/canonical.mjs';
import { generateKeys, keyIdOf, loadPrivateKey, writeKeyPair } from '../src/keys.mjs';
import {
  BaselineError, buildProposal, digestOf, installBaseline, loadVerifiedBaseline, proposalChanges,
  signProposal, verifyBaseline, verifyChain,
} from '../src/baseline.mjs';
import { workspace } from './helpers.mjs';

const POLICY = { paths: ['/etc'] };
const FILE = {
  type: 'file', mode: '0644', uid: 0, gid: 0, ino: '1', mtime: '1', size: 0,
  sha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
};

function keyPair() {
  const keys = generateKeys();
  return { privateKey: keys.privatePem, publicKey: createPublicKey(keys.publicPem), keyId: keys.keyId };
}

function signed(entries = { '/etc/hosts': FILE }, parent = null, keys = keyPair()) {
  const proposal = buildProposal({
    parent: parent?.doc, parentDigest: parent?.digest, policy: POLICY, entries: new Map(Object.entries(entries)),
  });
  const doc = signProposal(proposal, keys.privateKey);
  return { doc, digest: digestOf(doc), keys };
}

test('canonical JSON is independent of key order', () => {
  assert.equal(canonicalize({ b: 1, a: { d: [2, { y: 1, x: 2 }], c: null } }), '{"a":{"c":null,"d":[2,{"x":2,"y":1}]},"b":1}');
  assert.equal(canonicalize({ a: 1, b: 2 }), canonicalize({ b: 2, a: 1 }));
});

test('a signed baseline verifies and records the signing key', () => {
  const { doc, keys } = signed();
  assert.equal(doc.seq, 1);
  assert.equal(doc.parent, null);
  assert.equal(doc.signature.keyId, keys.keyId);
  assert.equal(verifyBaseline(doc, keys.publicKey).digest, digestOf(doc));
});

test('any edit to a signed baseline breaks the signature', () => {
  const { doc, keys } = signed();
  const edits = [
    (d) => { d.entries['/etc/hosts'].sha256 = 'a'.repeat(64); },
    (d) => { d.entries['/etc/evil'] = { ...FILE }; },
    (d) => { delete d.entries['/etc/hosts']; },
    (d) => { d.policy.exclude = ['/etc/**']; },
    (d) => { d.seq = 99; },
    (d) => { d.entries['/etc/hosts'].mode = '4755'; },
  ];
  for (const edit of edits) {
    const copy = structuredClone(doc);
    edit(copy);
    assert.throws(() => verifyBaseline(copy, keys.publicKey), (error) => error instanceof BaselineError && error.code === 'signature');
  }
});

test('a baseline signed by another key is rejected even if internally valid', () => {
  const { doc } = signed();
  const other = keyPair();
  assert.throws(() => verifyBaseline(doc, other.publicKey), (error) => error.code === 'key');
  // Re-signing with the attacker's key still fails against the trusted key.
  const forged = signed({ '/etc/hosts': FILE }, null, other).doc;
  assert.throws(() => verifyBaseline(forged, keyPair().publicKey), (error) => error.code === 'key');
});

test('unsigned and malformed documents are rejected', () => {
  const { doc, keys } = signed();
  const { signature, ...unsigned } = doc;
  assert.throws(() => verifyBaseline(unsigned, keys.publicKey), /not signed/);
  assert.throws(() => verifyBaseline({ ...doc, format: 'other' }, keys.publicKey), /Not an imon-baseline/);
});

test('versions form a hash chain that verifyChain checks', async (t) => {
  const dir = await workspace(t);
  const path = join(dir, 'baseline.json');
  const first = signed();
  await installBaseline(path, first.doc);
  const second = signed({ '/etc/hosts': { ...FILE, mode: '0600' } }, first, first.keys);
  await installBaseline(path, second.doc);
  const third = signed({ '/etc/hosts': { ...FILE, mode: '0640' } }, second, first.keys);
  await installBaseline(path, third.doc);

  assert.equal(second.doc.seq, 2);
  assert.equal(second.doc.parent, first.digest);
  const chain = await verifyChain(path, first.keys.publicKey);
  assert.deepEqual(chain.versions.map((v) => v.seq), [1, 2, 3]);
  assert.deepEqual(chain.problems, []);

  // Removing a version from the history is detected as a gap.
  await writeFile(join(dir, 'history', 'baseline.000002.json'), JSON.stringify(first.doc));
  const broken = await verifyChain(path, first.keys.publicKey);
  assert.ok(broken.problems.length > 0);
});

test('proposal changes are computed from the parent, not from the proposal', () => {
  const parent = signed();
  const proposal = buildProposal({
    parent: parent.doc, parentDigest: parent.digest, policy: POLICY,
    entries: new Map([['/etc/hosts', { ...FILE, mode: '0666' }], ['/etc/new', FILE]]),
  });
  const changes = proposalChanges(parent.doc, proposal);
  assert.deepEqual(changes.map((c) => [c.path, c.changes.map((x) => x.kind)]), [
    ['/etc/hosts', ['permissions']],
    ['/etc/new', ['added']],
  ]);
});

test('private keys are written owner-only and can be passphrase-protected', async (t) => {
  const dir = await workspace(t);
  const keys = await writeKeyPair(join(dir, 'keys'), 'admin', 'correct horse');
  const pem = await readFile(keys.privatePath, 'utf8');
  assert.match(pem, /ENCRYPTED PRIVATE KEY/);
  if (process.platform !== 'win32') {
    const { stat } = await import('node:fs/promises');
    assert.equal((await stat(keys.privatePath)).mode & 0o777, 0o600);
  }
  await assert.rejects(loadPrivateKey(keys.privatePath), /encrypted/);
  await assert.rejects(loadPrivateKey(keys.privatePath, 'wrong'), /passphrase/);
  const key = await loadPrivateKey(keys.privatePath, 'correct horse');
  assert.equal(keyIdOf(createPublicKey(key)), keys.keyId);
  await assert.rejects(writeKeyPair(join(dir, 'keys'), 'admin'), /EEXIST/);
});

test('loading reports a missing baseline distinctly', async (t) => {
  const dir = await workspace(t);
  await mkdir(dir, { recursive: true });
  await assert.rejects(loadVerifiedBaseline(join(dir, 'none.json'), keyPair().publicKey), (error) => error.code === 'missing');
});
