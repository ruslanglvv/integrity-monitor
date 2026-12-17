import { randomUUID } from 'node:crypto';
import { hostname } from 'node:os';
import { describeChanges } from '../diff.mjs';

const host = hostname();

// Adds owner/group names to an entry for display; hashes are shortened.
export function presentEntry(entry, names) {
  if (!entry) return null;
  return {
    type: entry.type,
    mode: entry.mode,
    owner: names ? `${names.user(entry.uid)}` : String(entry.uid),
    group: names ? `${names.group(entry.gid)}` : String(entry.gid),
    uid: entry.uid,
    gid: entry.gid,
    size: entry.size,
    sha256: entry.sha256,
    target: entry.target,
    mtime: entry.mtime ? new Date(Number(BigInt(entry.mtime) / 1_000_000n)).toISOString() : undefined,
  };
}

export function makeAlert({ type, severity, title, context, ...rest }) {
  return {
    id: randomUUID(),
    time: new Date().toISOString(),
    host,
    type,
    severity,
    title,
    ...rest,
    agent: context,
  };
}

export function fileChangeAlert({ path, before, after, changes, classification, actor, detection, names, context }) {
  const summary = describeChanges(changes);
  const lead = classification.reasons.find((reason) => /setuid|setgid|world-writable|rewound|symbolic/.test(reason));
  return makeAlert({
    type: 'FILE_CHANGE',
    severity: classification.severity,
    title: `${path}: ${lead ? `${lead} (${summary})` : summary}`,
    path,
    changes: changes.map((change) => change.kind),
    detection,
    before: presentEntry(before, names),
    after: presentEntry(after, names),
    reasons: classification.reasons,
    tags: classification.tags,
    actor: actor ?? undefined,
    context,
  });
}
