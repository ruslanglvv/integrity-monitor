import { createHash } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { lstat, readFile, readdir, realpath, writeFile } from 'node:fs/promises';
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';

async function hashFile(path) {
  const hash = createHash('sha256');
  for await (const chunk of createReadStream(path)) hash.update(chunk);
  return hash.digest('hex');
}

export async function scan(root) {
  const files = new Map();

  async function visit(directory, prefix = '') {
    const entries = await readdir(directory, { withFileTypes: true });
    for (const entry of entries) {
      const path = join(directory, entry.name);
      const name = prefix + entry.name;
      if (entry.isDirectory()) await visit(path, name + '/');
      else if (entry.isFile()) files.set(name, await hashFile(path));
    }
  }

  await visit(root);
  return new Map([...files].sort(([left], [right]) => left < right ? -1 : Number(left > right)));
}

export function compare(baseline, current) {
  const changes = [];
  for (const [path, hash] of current) {
    if (!baseline.has(path)) changes.push({ status: 'ADDED', path });
    else if (baseline.get(path) !== hash) changes.push({ status: 'MODIFIED', path });
  }
  for (const path of baseline.keys()) {
    if (!current.has(path)) changes.push({ status: 'MISSING', path });
  }
  return changes;
}

export async function preparePaths(directory, baseline) {
  const root = await realpath(directory);
  const parent = await realpath(dirname(resolve(baseline)));
  const target = join(parent, basename(resolve(baseline)));
  const rel = relative(root, target);
  const outside = isAbsolute(rel) || rel === '..' || rel.startsWith('..' + sep);
  if (!outside) throw new Error('Store the baseline outside the monitored folder.');
  return { root, target };
}

export async function saveBaseline(target, files) {
  const data = { version: 1, algorithm: 'sha256', files: Object.fromEntries(files) };
  await writeFile(target, JSON.stringify(data, null, 2) + '\n', { flag: 'wx' });
}

export async function loadBaseline(target) {
  if (!(await lstat(target)).isFile()) throw new Error('Expected a regular baseline file.');
  const data = JSON.parse(await readFile(target, 'utf8'));
  if (data?.version !== 1 || data.algorithm !== 'sha256' ||
      !data.files || typeof data.files !== 'object' || Array.isArray(data.files)) {
    throw new Error('Invalid baseline format.');
  }

  const entries = Object.entries(data.files);
  if (entries.some(([, hash]) => typeof hash !== 'string' || !/^[0-9a-f]{64}$/.test(hash))) {
    throw new Error('Invalid SHA-256 digest in baseline.');
  }
  return new Map(entries);
}
