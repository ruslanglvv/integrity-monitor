import { createHash } from 'node:crypto';

// Deterministic JSON: object keys sorted at every level, no whitespace.
// Signatures and hash chains are computed over this form, so the same data
// always produces the same bytes regardless of key insertion order.
export function canonicalize(value) {
  if (value === null || typeof value !== 'object') {
    if (typeof value === 'number' && !Number.isFinite(value)) {
      throw new TypeError('Cannot canonicalize a non-finite number.');
    }
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return `[${value.map(canonicalize).join(',')}]`;
  const keys = Object.keys(value).filter((key) => value[key] !== undefined).sort();
  return `{${keys.map((key) => `${JSON.stringify(key)}:${canonicalize(value[key])}`).join(',')}}`;
}

export function sha256(data) {
  return createHash('sha256').update(data).digest('hex');
}
