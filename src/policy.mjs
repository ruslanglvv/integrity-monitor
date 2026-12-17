import { isAbsolute, normalize } from 'node:path';

export const SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'];
const CHANGE_KINDS = [
  'added', 'deleted', 'content', 'type', 'target', 'permissions', 'owner', 'group',
  'timestomp', 'mtime', 'replaced',
];

export function severityRank(severity) {
  const rank = SEVERITIES.indexOf(severity);
  if (rank < 0) throw new Error(`Unknown severity "${severity}".`);
  return rank;
}

export function maxSeverity(a, b) {
  return severityRank(a) >= severityRank(b) ? a : b;
}

// Minimal glob support for absolute paths:
//   **  any number of path segments    *  anything except "/"    ?  one character except "/"
export function globToRegExp(glob) {
  let source = '';
  for (let i = 0; i < glob.length; i += 1) {
    const char = glob[i];
    if (char === '*') {
      if (glob[i + 1] === '*') {
        i += 1;
        if (glob[i + 1] === '/') {
          i += 1;
          source += '(?:.*/)?';
        } else {
          source += '.*';
        }
      } else {
        source += '[^/]*';
      }
    } else if (char === '?') {
      source += '[^/]';
    } else {
      source += char.replace(/[.+^${}()|[\]\\]/g, '\\$&');
    }
  }
  return new RegExp(`^${source}$`);
}

function fail(message) {
  throw new Error(`Invalid policy: ${message}`);
}

// Validates a policy and fills in defaults. The result is what gets embedded
// (and signed) in the baseline, so an attacker cannot add exclusions or
// silence alert channels without invalidating the signature.
export function normalizePolicy(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) fail('expected an object.');
  const paths = raw.paths;
  if (!Array.isArray(paths) || paths.length === 0) fail('"paths" must list at least one absolute path.');
  const roots = [...new Set(paths.map((path) => {
    if (typeof path !== 'string' || !isAbsolute(path)) fail(`"${path}" is not an absolute path.`);
    const clean = normalize(path);
    return clean.length > 1 ? clean.replace(/\/+$/, '') : clean;
  }))].sort();

  const exclude = raw.exclude ?? [];
  if (!Array.isArray(exclude) || exclude.some((glob) => typeof glob !== 'string')) {
    fail('"exclude" must be a list of glob strings.');
  }

  const rules = (raw.rules ?? []).map((rule, index) => {
    if (!rule || typeof rule.match !== 'string') fail(`rule ${index} needs a "match" glob.`);
    if (rule.severity !== undefined && !SEVERITIES.includes(rule.severity)) {
      fail(`rule ${index} has unknown severity "${rule.severity}".`);
    }
    const on = rule.on ?? undefined;
    if (on !== undefined && (!Array.isArray(on) || on.some((kind) => !CHANGE_KINDS.includes(kind)))) {
      fail(`rule ${index} "on" must list change kinds: ${CHANGE_KINDS.join(', ')}.`);
    }
    return {
      match: rule.match,
      severity: rule.severity ?? 'medium',
      tags: Array.isArray(rule.tags) ? rule.tags.map(String) : [],
      description: typeof rule.description === 'string' ? rule.description : undefined,
      on,
    };
  });

  const alerts = raw.alerts ?? {};
  if (typeof alerts !== 'object' || Array.isArray(alerts)) fail('"alerts" must be an object.');
  if (alerts.minSeverity !== undefined && !SEVERITIES.includes(alerts.minSeverity)) {
    fail(`unknown alerts.minSeverity "${alerts.minSeverity}".`);
  }

  const integer = (value, fallback, min, name) => {
    if (value === undefined) return fallback;
    if (!Number.isInteger(value) || value < min) fail(`"${name}" must be an integer >= ${min}.`);
    return value;
  };

  return {
    paths: roots,
    exclude,
    rules,
    rescanSeconds: integer(raw.rescanSeconds, 300, 5, 'rescanSeconds'),
    debounceMs: integer(raw.debounceMs, 300, 0, 'debounceMs'),
    alerts: {
      jsonl: alerts.jsonl ?? undefined,
      webhook: alerts.webhook ?? undefined,
      syslog: alerts.syslog ?? undefined,
      minSeverity: alerts.minSeverity ?? 'info',
      heartbeatSeconds: integer(alerts.heartbeatSeconds, 15, 1, 'alerts.heartbeatSeconds'),
    },
  };
}

export function isUnder(path, root) {
  if (path === root) return true;
  return path.startsWith(root === '/' ? '/' : `${root}/`);
}

// Adds matchers to a normalized policy. Not serialized.
export function compilePolicy(policy) {
  const excludes = policy.exclude.map(globToRegExp);
  const rules = policy.rules.map((rule) => ({ ...rule, regex: globToRegExp(rule.match) }));
  return {
    ...policy,
    rules,
    isExcluded: (path) => excludes.some((regex) => regex.test(path)),
    inScope: (path) => policy.paths.some((root) => isUnder(path, root)),
  };
}
