import assert from 'node:assert/strict';
import { chmod, mkdir, readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { test } from 'node:test';
import { imon, workspace } from './helpers.mjs';

async function project(t) {
  const dir = await workspace(t);
  const root = join(dir, 'srv');
  await mkdir(join(root, 'conf'), { recursive: true });
  await writeFile(join(root, 'conf', 'app.conf'), 'debug=false\n');
  await writeFile(join(root, 'motd'), 'hello\n');
  const policy = join(dir, 'policy.json');
  await writeFile(policy, JSON.stringify({ paths: [root] }));
  const keys = join(dir, 'keys');
  const baseline = join(dir, 'state', 'baseline.json');
  const pub = join(keys, 'admin.pub');
  const key = join(keys, 'admin.key');
  assert.equal(imon(['keygen', '--out', keys]).status, 0);
  assert.equal(imon(['propose', '--policy', policy, '--out', join(dir, 'p1.json')]).status, 0);
  assert.equal(imon(['sign', join(dir, 'p1.json'), '--key', key, '--out', baseline, '--yes']).status, 0);
  return { dir, root, baseline, pub, key };
}

test('check exit codes: 0 clean, 1 changes, 2 untrusted baseline', async (t) => {
  const { root, baseline, pub } = await project(t);
  const clean = imon(['check', '--baseline', baseline, '--pubkey', pub]);
  assert.equal(clean.status, 0, clean.stderr);
  assert.match(clean.stdout, /0 change\(s\) found/);

  await writeFile(join(root, 'conf', 'app.conf'), 'debug=true\n');
  await chmod(join(root, 'motd'), 0o666);
  const dirty = imon(['check', '--baseline', baseline, '--pubkey', pub, '--json']);
  assert.equal(dirty.status, 1);
  const rows = JSON.parse(dirty.stdout);
  assert.deepEqual(rows.map((r) => [r.path.slice(root.length), r.changes]), [
    ['/motd', ['permissions']],
    ['/conf/app.conf', ['content']],
  ]);

  const doc = JSON.parse(await readFile(baseline, 'utf8'));
  doc.entries[join(root, 'conf', 'app.conf')].sha256 = '0'.repeat(64);
  await writeFile(baseline, JSON.stringify(doc));
  const forged = imon(['check', '--baseline', baseline, '--pubkey', pub]);
  assert.equal(forged.status, 2);
  assert.match(forged.stderr, /tampered/);
});

test('approve accepts only the selected paths and keeps the chain verifiable', async (t) => {
  const { root, baseline, pub, key } = await project(t);
  await writeFile(join(root, 'conf', 'app.conf'), 'debug=true\n');
  await writeFile(join(root, 'motd'), 'pwned\n');
  const approve = imon(['approve', '--baseline', baseline, '--key', key, '--path', `${root}/conf/**`, '--note', 'enable debug', '--yes']);
  assert.equal(approve.status, 0, approve.stderr);
  assert.match(approve.stderr, /1 change\(s\) will become trusted/);

  const check = imon(['check', '--baseline', baseline, '--pubkey', pub, '--json']);
  assert.deepEqual(JSON.parse(check.stdout).map((r) => r.path), [join(root, 'motd')]);

  const verify = imon(['verify', '--baseline', baseline, '--pubkey', pub]);
  assert.equal(verify.status, 0);
  assert.match(verify.stdout, /Chain of 2 signed version\(s\) is intact/);
});

test('signing refuses a proposal made against an outdated baseline', async (t) => {
  const { dir, root, baseline, pub, key } = await project(t);
  const stale = join(dir, 'stale.json');
  assert.equal(imon(['propose', '--baseline', baseline, '--pubkey', pub, '--out', stale]).status, 0);
  await writeFile(join(root, 'motd'), 'changed\n');
  assert.equal(imon(['approve', '--baseline', baseline, '--key', key, '--yes']).status, 0);
  const result = imon(['sign', stale, '--key', key, '--out', baseline, '--yes']);
  assert.equal(result.status, 2);
  assert.match(result.stderr, /different baseline/);
});

test('without --yes and without a terminal, nothing is signed', async (t) => {
  const { root, baseline, key } = await project(t);
  await writeFile(join(root, 'motd'), 'changed\n');
  const result = imon(['approve', '--baseline', baseline, '--key', key]);
  assert.equal(result.status, 1);
  assert.match(result.stderr, /Not signed/);
});

test('usage errors exit with 2', () => {
  assert.equal(imon(['frobnicate']).status, 2);
  assert.equal(imon(['check']).status, 2);
  assert.equal(imon(['--help']).status, 0);
});
