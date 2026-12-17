import { readFile, writeFile } from 'node:fs/promises';
import { createInterface } from 'node:readline/promises';
import { parseArgs } from 'node:util';
import { Agent } from './agent.mjs';
import {
  BaselineError, buildProposal, digestOf, entriesMap, installBaseline, loadVerifiedBaseline,
  proposalChanges, signProposal, verifyChain,
} from './baseline.mjs';
import { createPublicKey } from 'node:crypto';
import { classify, describeChanges, diffMaps } from './diff.mjs';
import { keyIdOf, loadPrivateKey, loadPublicKey, writeKeyPair } from './keys.mjs';
import { compilePolicy, globToRegExp, normalizePolicy, severityRank } from './policy.mjs';
import { scanPaths } from './scanner.mjs';
import { verifyAlertLog } from './alerts/sinks.mjs';

const USAGE = `imon - real-time file integrity monitor with a signed baseline

Key management (run on the administrator's machine, never on the monitored host)
  imon keygen --out <dir> [--name admin]            create an Ed25519 signing key pair
                                                     (encrypted if IMON_KEY_PASSPHRASE is set)

Baseline lifecycle
  imon propose --policy <policy.json> --out <proposal.json>
                                                     first baseline: scan and write an unsigned proposal
  imon propose --baseline <b.json> --pubkey <k.pub> --out <proposal.json> [--path <glob>]... [--policy <p.json>] [--note <text>]
                                                     next baseline: accept current state (all, or only --path globs)
  imon sign <proposal.json> --key <admin.key> --out <baseline.json> [--yes]
                                                     review the changes and sign; installs atomically, archives the old version
  imon approve --baseline <b.json> --key <admin.key> [--path <glob>]... [--note <text>] [--yes]
                                                     propose + sign in one step (when the key is at hand)

Monitoring
  imon check --baseline <b.json> --pubkey <k.pub> [--json]
                                                     one-off comparison; exit 0 clean, 1 changes, 2 untrusted baseline
  imon agent --baseline <b.json> --pubkey <k.pub> [--webhook <url>] [--webhook-secret-file <f>]
             [--jsonl <file>] [--syslog <host:port>] [--no-audit] [--pin-key <keyId>]
                                                     real-time monitoring with attribution and alerting

Verification
  imon verify --baseline <b.json> --pubkey <k.pub>  check the signature and the whole version chain
  imon verify-log <alerts.jsonl>                    check the hash chain of the alert log
`;

const OPTIONS = {
  out: { type: 'string' },
  name: { type: 'string' },
  policy: { type: 'string' },
  baseline: { type: 'string' },
  pubkey: { type: 'string' },
  key: { type: 'string' },
  path: { type: 'string', multiple: true },
  note: { type: 'string' },
  yes: { type: 'boolean' },
  json: { type: 'boolean' },
  webhook: { type: 'string' },
  'webhook-secret-file': { type: 'string' },
  jsonl: { type: 'string' },
  syslog: { type: 'string' },
  'no-audit': { type: 'boolean' },
  'audit-log': { type: 'string' },
  'pin-key': { type: 'string' },
  quiet: { type: 'boolean' },
  help: { type: 'boolean', short: 'h' },
};

class UsageError extends Error {}

function need(values, ...names) {
  for (const name of names) if (!values[name]) throw new UsageError(`Missing --${name}.`);
}

const passphrase = () => process.env.IMON_KEY_PASSPHRASE || undefined;
const readJson = async (path) => JSON.parse(await readFile(path, 'utf8'));

function printChanges(changes, policy, { json = false, stream = process.stdout } = {}) {
  const rows = changes.map((change) => ({ ...change, ...classify(change, policy) }))
    .sort((a, b) => severityRank(b.severity) - severityRank(a.severity) || (a.path < b.path ? -1 : 1));
  if (json) {
    stream.write(`${JSON.stringify(rows.map(({ path, severity, changes: c, reasons, tags }) => ({
      path, severity, changes: c.map((x) => x.kind), reasons, tags,
    })), null, 2)}\n`);
    return rows;
  }
  for (const row of rows) {
    const extra = [row.reasons.join('; '), row.tags.length ? `[${row.tags.join(', ')}]` : ''].filter(Boolean).join(' ');
    stream.write(`${row.severity.toUpperCase().padEnd(8)} ${row.path}  ${describeChanges(row.changes)}${extra ? `  - ${extra}` : ''}\n`);
  }
  return rows;
}

async function scanFor(policy) {
  const compiled = compilePolicy(policy);
  return scanPaths(compiled.paths, {
    isExcluded: compiled.isExcluded,
    onError: (path, error) => process.stderr.write(`warning: cannot read ${path}: ${error.message}\n`),
  });
}

async function makeProposal(values, publicKey) {
  if (!values.baseline) {
    need(values, 'policy');
    const policy = normalizePolicy(await readJson(values.policy));
    return buildProposal({ policy, entries: await scanFor(policy), note: values.note ?? 'initial baseline' });
  }
  if (!publicKey) need(values, 'pubkey');
  const trusted = publicKey ?? await loadPublicKey(values.pubkey);
  const { doc, digest } = await loadVerifiedBaseline(values.baseline, trusted);
  const policy = values.policy ? normalizePolicy(await readJson(values.policy)) : doc.policy;
  const scanned = await scanFor(policy);
  let entries = scanned;
  if (values.path?.length) {
    // Accept only the selected paths; everything else keeps its trusted value.
    const selected = values.path.map(globToRegExp);
    const pick = (path) => selected.some((regex) => regex.test(path));
    entries = new Map([...entriesMap(doc)].filter(([path]) => !pick(path)));
    for (const [path, entry] of scanned) if (pick(path)) entries.set(path, entry);
  }
  return buildProposal({ parent: doc, parentDigest: digest, policy, entries, note: values.note });
}

async function confirm(question) {
  if (!process.stdin.isTTY) return false;
  const rl = createInterface({ input: process.stdin, output: process.stderr });
  try {
    return /^y(es)?$/i.test((await rl.question(question)).trim());
  } finally {
    rl.close();
  }
}

// Shows the administrator exactly what they are about to trust, computed from
// the current signed baseline rather than from the proposal's own claims.
async function reviewAndSign(proposal, values) {
  const privateKey = await loadPrivateKey(values.key, passphrase());
  const publicKey = createPublicKey(privateKey);
  let parent = null;
  try {
    parent = (await loadVerifiedBaseline(values.out, publicKey)).doc;
  } catch (error) {
    if (error.code !== 'missing') throw error;
  }
  if (proposal.parentDigest !== (parent ? digestOf(parent) : null)) {
    throw new BaselineError('chain', `Proposal was made against a different baseline (parent seq ${proposal.parentSeq}); current is seq ${parent?.seq ?? 'none'}. Create a new proposal.`);
  }
  const changes = proposalChanges(parent, proposal);
  const policyChanged = parent && JSON.stringify(parent.policy) !== JSON.stringify(normalizePolicy(proposal.policy));
  process.stderr.write(`Signing key ${keyIdOf(publicKey)}; baseline seq ${proposal.parentSeq} -> ${proposal.parentSeq + 1} for host ${proposal.host}\n`);
  if (!parent) process.stderr.write(`Initial baseline: ${Object.keys(proposal.entries).length} objects under ${proposal.policy.paths.join(', ')}\n`);
  else {
    process.stderr.write(`${changes.length} change(s) will become trusted${policyChanged ? ' (policy also changes)' : ''}:\n`);
    printChanges(changes, compilePolicy(proposal.policy), { stream: process.stderr });
  }
  if (!values.yes && !(await confirm('Sign and install this baseline? [y/N] '))) {
    process.stderr.write('Not signed.\n');
    return 1;
  }
  const doc = signProposal(proposal, privateKey, { approvedBy: process.env.IMON_APPROVER || undefined });
  await installBaseline(values.out, doc);
  process.stdout.write(`Installed baseline seq ${doc.seq} (${Object.keys(doc.entries).length} objects) at ${values.out}\n`);
  return 0;
}

const commands = {
  async keygen(values) {
    need(values, 'out');
    const keys = await writeKeyPair(values.out, values.name ?? 'admin', passphrase());
    process.stdout.write(`Key ID ${keys.keyId}\n  private: ${keys.privatePath}${passphrase() ? ' (encrypted)' : ' (UNENCRYPTED: set IMON_KEY_PASSPHRASE)'}\n  public:  ${keys.publicPath}\n`);
    return 0;
  },

  async propose(values) {
    need(values, 'out');
    const proposal = await makeProposal(values);
    await writeFile(values.out, JSON.stringify(proposal, null, 2) + '\n');
    process.stdout.write(`Proposal for seq ${proposal.parentSeq + 1} written to ${values.out} (${Object.keys(proposal.entries).length} objects). Sign it with: imon sign ${values.out} --key <admin.key> --out <baseline.json>\n`);
    return 0;
  },

  async sign(values, [proposalPath]) {
    if (!proposalPath) throw new UsageError('Give the proposal file to sign.');
    need(values, 'key', 'out');
    return reviewAndSign(await readJson(proposalPath), values);
  },

  async approve(values) {
    need(values, 'baseline', 'key');
    const publicKey = createPublicKey(await loadPrivateKey(values.key, passphrase()));
    const proposal = await makeProposal(values, publicKey);
    return reviewAndSign(proposal, { ...values, out: values.baseline });
  },

  async check(values) {
    need(values, 'baseline', 'pubkey');
    const { doc } = await loadVerifiedBaseline(values.baseline, await loadPublicKey(values.pubkey));
    const policy = compilePolicy(doc.policy);
    const changes = diffMaps(entriesMap(doc), await scanFor(doc.policy));
    const rows = printChanges(changes, policy, { json: values.json });
    if (!values.json) process.stdout.write(`Baseline seq ${doc.seq} verified. ${changes.length} change(s) found.\n`);
    return rows.length ? 1 : 0;
  },

  async verify(values) {
    need(values, 'baseline', 'pubkey');
    const publicKey = await loadPublicKey(values.pubkey);
    const { versions, problems } = await verifyChain(values.baseline, publicKey);
    for (const version of versions) {
      process.stdout.write(`seq ${String(version.seq).padStart(4)}  ${version.digest.slice(0, 16)}  ${version.createdAt}  ${version.note ?? ''}\n`);
    }
    if (problems.length) {
      for (const problem of problems) process.stdout.write(`PROBLEM: ${problem}\n`);
      return 1;
    }
    process.stdout.write(`Chain of ${versions.length} signed version(s) is intact (key ${keyIdOf(publicKey)}).\n`);
    return 0;
  },

  async 'verify-log'(values, [path]) {
    if (!path) throw new UsageError('Give the alert log to verify.');
    const result = await verifyAlertLog(path);
    process.stdout.write(result.ok
      ? `Alert log intact: ${result.count} record(s), head ${result.head.slice(0, 16)}\n`
      : `Alert log BROKEN after ${result.count} valid record(s): ${result.error}\n`);
    return result.ok ? 0 : 1;
  },

  async agent(values) {
    need(values, 'baseline', 'pubkey');
    const secretFile = values['webhook-secret-file'] ?? process.env.IMON_WEBHOOK_SECRET_FILE;
    const agent = new Agent({
      baselinePath: values.baseline,
      pubkeyPath: values.pubkey,
      webhook: values.webhook,
      webhookSecret: secretFile ? (await readFile(secretFile, 'utf8')).trim() : process.env.IMON_WEBHOOK_SECRET,
      jsonl: values.jsonl,
      syslog: values.syslog,
      audit: !values['no-audit'],
      auditLog: values['audit-log'],
      pinKeyId: values['pin-key'],
      console: !values.quiet,
    });
    await agent.start();
    await new Promise((resolve) => {
      for (const signal of ['SIGINT', 'SIGTERM']) {
        process.once(signal, () => agent.stop(signal).finally(resolve));
      }
    });
    return 0;
  },
};

export async function main(argv) {
  let parsed;
  try {
    parsed = parseArgs({ args: argv, options: OPTIONS, allowPositionals: true, strict: true });
  } catch (error) {
    process.stderr.write(`${error.message}\n\n${USAGE}`);
    return 2;
  }
  const [command, ...rest] = parsed.positionals;
  if (!command || parsed.values.help || !commands[command]) {
    process.stdout.write(USAGE);
    return command && !commands[command] ? 2 : 0;
  }
  try {
    return await commands[command](parsed.values, rest);
  } catch (error) {
    process.stderr.write(`error: ${error.message}\n`);
    if (error instanceof UsageError) process.stderr.write(`\n${USAGE}`);
    return 2;
  }
}
