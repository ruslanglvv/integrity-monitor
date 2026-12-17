import assert from 'node:assert/strict';
import { chmod, mkdir, rm, symlink, utimes, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { test } from 'node:test';
import { classify, diffEntry, diffMaps } from '../src/diff.mjs';
import { compilePolicy, globToRegExp, normalizePolicy } from '../src/policy.mjs';
import { scanPaths, statEntry } from '../src/scanner.mjs';
import { workspace } from './helpers.mjs';

const base = { type: 'file', mode: '0644', uid: 0, gid: 0, ino: '10', mtime: '1000', size: 3, sha256: 'a'.repeat(64) };
const kinds = (before, after) => diffEntry(before, after).map((change) => change.kind);

test('globs match absolute paths', () => {
  assert.ok(globToRegExp('/etc/**').test('/etc/ssh/sshd_config'));
  assert.ok(globToRegExp('/etc/**').test('/etc/x'));
  assert.ok(globToRegExp('/root/.ssh/**').test('/root/.ssh/authorized_keys'));
  assert.ok(globToRegExp('/etc/cron*/**').test('/etc/cron.d/job'));
  assert.ok(globToRegExp('/etc/*.conf').test('/etc/a.conf'));
  assert.ok(!globToRegExp('/etc/*.conf').test('/etc/sub/a.conf'));
  assert.ok(globToRegExp('/etc/**/*.conf').test('/etc/a.conf'));
  assert.ok(globToRegExp('/etc/**/*.conf').test('/etc/x/y/a.conf'));
  assert.ok(!globToRegExp('/etc/passwd').test('/etc/passwd-'));
});

test('policy validation rejects unsafe or malformed input', () => {
  assert.throws(() => normalizePolicy({}), /at least one/);
  assert.throws(() => normalizePolicy({ paths: ['relative/path'] }), /absolute/);
  assert.throws(() => normalizePolicy({ paths: ['/etc'], rules: [{ match: '/x', severity: 'urgent' }] }), /unknown severity/);
  const policy = normalizePolicy({ paths: ['/etc/', '/etc'] });
  assert.deepEqual(policy.paths, ['/etc']);
  assert.equal(policy.rescanSeconds, 300);
});

test('content, metadata and type changes are told apart', () => {
  assert.deepEqual(kinds(null, base), ['added']);
  assert.deepEqual(kinds(base, null), ['deleted']);
  assert.deepEqual(kinds(base, { ...base }), []);
  assert.deepEqual(kinds(base, { ...base, sha256: 'b'.repeat(64), mtime: '2000' }), ['content']);
  assert.deepEqual(kinds(base, { ...base, mode: '0600' }), ['permissions']);
  assert.deepEqual(kinds(base, { ...base, uid: 1000, gid: 1000 }), ['owner', 'group']);
  assert.deepEqual(kinds(base, { ...base, mtime: '2000' }), ['mtime']);
  assert.deepEqual(kinds(base, { ...base, ino: '11' }), ['replaced']);
  assert.deepEqual(kinds(base, { type: 'symlink', mode: '0777', uid: 0, gid: 0, ino: '9', mtime: '1', target: '/tmp/x' }), ['type']);
});

test('content changed while the timestamp went backwards is flagged as timestomping', () => {
  assert.deepEqual(kinds(base, { ...base, sha256: 'b'.repeat(64), mtime: '1000' }), ['content', 'timestomp']);
  assert.deepEqual(kinds(base, { ...base, sha256: 'b'.repeat(64), mtime: '500' }), ['content', 'timestomp']);
});

test('severity escalates for dangerous metadata and policy-critical paths', () => {
  const policy = compilePolicy(normalizePolicy({
    paths: ['/'],
    rules: [{ match: '/root/.ssh/**', severity: 'critical', tags: ['T1098.004'], description: 'SSH keys' }],
  }));
  const rate = (path, before, after) => classify({ path, before, after, changes: diffEntry(before, after) }, policy);

  assert.equal(rate('/x', base, { ...base, mtime: '2000' }).severity, 'low');
  assert.equal(rate('/x', base, { ...base, sha256: 'b'.repeat(64), mtime: '2000' }).severity, 'medium');

  const setuid = rate('/usr/local/bin/x', base, { ...base, mode: '4755' });
  assert.equal(setuid.severity, 'critical');
  assert.deepEqual(setuid.tags, ['T1548.001']);
  assert.equal(rate('/x', { ...base, mode: '4755' }, { ...base, mode: '4755', mtime: '2000' }).severity, 'low');

  assert.equal(rate('/etc/shadow', base, { ...base, mode: '0666' }).severity, 'high');
  assert.equal(rate('/tmp', { ...base, type: 'dir' }, { ...base, type: 'dir', mode: '1777' }).severity, 'medium');
  assert.equal(rate('/etc/x', base, { ...base, uid: 1000 }).severity, 'high');
  assert.equal(rate('/etc/x', base, { ...base, sha256: 'b'.repeat(64) }).severity, 'high');

  const key = rate('/root/.ssh/authorized_keys', null, base);
  assert.equal(key.severity, 'critical');
  assert.deepEqual(key.tags, ['T1098.004']);
  assert.ok(key.reasons.includes('SSH keys'));
});

test('the scanner records metadata, follows no symlinks and honours exclusions', async (t) => {
  const dir = await workspace(t);
  const root = join(dir, 'root');
  await mkdir(join(root, 'sub'), { recursive: true });
  await mkdir(join(root, 'cache'));
  await writeFile(join(root, 'a.txt'), 'abc');
  await writeFile(join(root, 'cache', 'junk'), 'x');
  await writeFile(join(root, 'sub', 'empty'), '');
  await symlink('/etc/passwd', join(root, 'link'));
  await chmod(join(root, 'a.txt'), 0o640);

  const map = await scanPaths([root], { isExcluded: (path) => path.endsWith('/cache') });
  assert.deepEqual([...map.keys()].map((p) => p.slice(root.length) || '/'), ['/', '/a.txt', '/link', '/sub', '/sub/empty']);
  const file = map.get(join(root, 'a.txt'));
  assert.equal(file.type, 'file');
  assert.equal(file.mode, '0640');
  assert.equal(file.size, 3);
  assert.equal(file.sha256, 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  assert.equal(map.get(join(root, 'sub', 'empty')).sha256, 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
  assert.deepEqual({ type: map.get(join(root, 'link')).type, target: map.get(join(root, 'link')).target }, { type: 'symlink', target: '/etc/passwd' });
  assert.equal(await statEntry(join(root, 'missing')), null);
});

test('a same-size edit that restores the timestamp is still caught', async (t) => {
  const dir = await workspace(t);
  const file = join(dir, 'config');
  await writeFile(file, 'original');
  const old = new Date('2024-01-01T00:00:00Z');
  await utimes(file, old, old);
  const before = await scanPaths([dir]);
  await writeFile(file, 'modified');
  await utimes(file, old, old);
  const changes = diffMaps(before, await scanPaths([dir]));
  assert.equal(changes.length, 1);
  assert.deepEqual(changes[0].changes.map((c) => c.kind), ['content', 'timestomp']);
  await rm(file);
});
