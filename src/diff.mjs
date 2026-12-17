import { maxSeverity } from './policy.mjs';

// Compares the trusted (baseline) state of one path with what is on disk now.
// Returns a list of change descriptors; an empty list means "matches baseline".
export function diffEntry(before, after) {
  if (!before && !after) return [];
  if (!before) return [{ kind: 'added' }];
  if (!after) return [{ kind: 'deleted' }];
  if (before.type !== after.type) return [{ kind: 'type', from: before.type, to: after.type }];

  const changes = [];
  const add = (kind, field) => {
    if (before[field] !== after[field]) changes.push({ kind, from: before[field], to: after[field] });
  };
  if (after.type === 'file') add('content', 'sha256');
  if (after.type === 'symlink') add('target', 'target');
  add('permissions', 'mode');
  add('owner', 'uid');
  add('group', 'gid');

  if (after.type === 'file') {
    const contentChanged = changes.some((change) => change.kind === 'content');
    const rewound = BigInt(after.mtime) <= BigInt(before.mtime);
    if (contentChanged && rewound) {
      // New content but the modification time did not move forward:
      // the timestamp was put back to hide the edit (touch -r / -d).
      changes.push({ kind: 'timestomp', from: before.mtime, to: after.mtime });
    } else if (!contentChanged && before.mtime !== after.mtime) {
      changes.push({ kind: 'mtime', from: before.mtime, to: after.mtime });
    }
    if (changes.length === 0 && before.ino !== after.ino) {
      changes.push({ kind: 'replaced', from: before.ino, to: after.ino });
    }
  }
  return changes;
}

export function diffMaps(baseline, current) {
  const paths = [...new Set([...baseline.keys(), ...current.keys()])].sort();
  const result = [];
  for (const path of paths) {
    const before = baseline.get(path) ?? null;
    const after = current.get(path) ?? null;
    const changes = diffEntry(before, after);
    if (changes.length) result.push({ path, before, after, changes });
  }
  return result;
}

const MEDIUM_KINDS = new Set([
  'added', 'deleted', 'content', 'type', 'target', 'permissions', 'owner', 'group',
]);

const modeBits = (entry) => (entry ? parseInt(entry.mode, 8) : 0);

// Assigns severity, MITRE ATT&CK tags and human-readable reasons to a change.
// Built-in metadata rules catch dangerous permission changes anywhere;
// policy rules add path-specific context (e.g. "/root/.ssh/** is critical").
export function classify({ path, before, after, changes }, policy) {
  const kinds = new Set(changes.map((change) => change.kind));
  let severity = [...kinds].some((kind) => MEDIUM_KINDS.has(kind)) ? 'medium' : 'low';
  const reasons = [];
  const tags = new Set();
  const raise = (level, reason, tag) => {
    severity = maxSeverity(severity, level);
    reasons.push(reason);
    if (tag) tags.add(tag);
  };

  const was = modeBits(before);
  const now = modeBits(after);
  const hadBit = (bit) => before && before.type === after?.type && (was & bit);

  if (after && after.type === 'file') {
    if ((now & 0o4000) && !hadBit(0o4000)) raise('critical', 'setuid bit set', 'T1548.001');
    if ((now & 0o2000) && !hadBit(0o2000)) raise('critical', 'setgid bit set', 'T1548.001');
  }
  if (after && after.type !== 'symlink') {
    const stickyDir = after.type === 'dir' && (now & 0o1000);
    if ((now & 0o002) && !hadBit(0o002) && !stickyDir) raise('high', 'became world-writable', 'T1222.002');
  }
  if (kinds.has('owner') && before.uid === 0) raise('high', 'ownership moved away from root', 'T1222.002');
  if (kinds.has('timestomp')) raise('high', 'modification time rewound to hide an edit', 'T1070.006');
  if (kinds.has('type') && after.type === 'symlink') raise('high', 'replaced by a symbolic link');

  for (const rule of policy.rules) {
    if (!rule.regex.test(path)) continue;
    if (rule.on && !rule.on.some((kind) => kinds.has(kind))) continue;
    severity = maxSeverity(severity, rule.severity);
    if (rule.description) reasons.push(rule.description);
    for (const tag of rule.tags) tags.add(tag);
  }
  return { severity, reasons, tags: [...tags].sort() };
}

const LABELS = {
  added: 'created',
  deleted: 'deleted',
  content: 'content modified',
  type: 'file type changed',
  target: 'symlink target changed',
  permissions: 'permissions changed',
  owner: 'owner changed',
  group: 'group changed',
  timestomp: 'timestamp rewound',
  mtime: 'timestamp changed',
  replaced: 'file replaced',
};

export function describeChanges(changes) {
  return changes.map((change) => LABELS[change.kind] ?? change.kind).join(', ');
}
