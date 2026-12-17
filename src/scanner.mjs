import { createHash } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { lstat, readdir, readlink } from 'node:fs/promises';
import { join } from 'node:path';

const GONE = new Set(['ENOENT', 'ENOTDIR']);

export async function hashFile(path) {
  const hash = createHash('sha256');
  for await (const chunk of createReadStream(path)) hash.update(chunk);
  return hash.digest('hex');
}

function typeOf(stats) {
  if (stats.isFile()) return 'file';
  if (stats.isDirectory()) return 'dir';
  if (stats.isSymbolicLink()) return 'symlink';
  return 'other';
}

export function formatMode(mode) {
  return (mode & 0o7777).toString(8).padStart(4, '0');
}

// One filesystem object as the monitor records it. Symlinks are never
// followed: the link itself (and its target string) is what gets tracked.
// Returns null when the path does not exist (or vanished mid-read).
export async function statEntry(path) {
  let stats;
  try {
    stats = await lstat(path, { bigint: true });
  } catch (error) {
    if (GONE.has(error.code)) return null;
    throw error;
  }
  const type = typeOf(stats);
  const entry = {
    type,
    mode: formatMode(Number(stats.mode)),
    uid: Number(stats.uid),
    gid: Number(stats.gid),
    ino: String(stats.ino),
    mtime: String(stats.mtimeNs),
  };
  try {
    if (type === 'file') {
      entry.size = Number(stats.size);
      entry.sha256 = await hashFile(path);
    } else if (type === 'symlink') {
      entry.target = await readlink(path);
    }
  } catch (error) {
    if (GONE.has(error.code)) return null;
    throw error;
  }
  return entry;
}

// Walks every root (depth-first, sorted) and returns Map<absolutePath, entry>.
export async function scanPaths(roots, { isExcluded = () => false, onError = () => {} } = {}) {
  const found = new Map();

  async function visit(path) {
    if (isExcluded(path)) return;
    let entry;
    try {
      entry = await statEntry(path);
    } catch (error) {
      onError(path, error);
      return;
    }
    if (!entry) return;
    found.set(path, entry);
    if (entry.type !== 'dir') return;
    let names;
    try {
      names = await readdir(path);
    } catch (error) {
      if (!GONE.has(error.code)) onError(path, error);
      return;
    }
    names.sort();
    for (const name of names) await visit(join(path, name));
  }

  for (const root of roots) await visit(root);
  return new Map([...found].sort(([a], [b]) => (a < b ? -1 : Number(a > b))));
}
