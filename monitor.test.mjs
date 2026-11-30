import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const cli = fileURLToPath(new URL('./cli.mjs', import.meta.url));

async function fixture(t) {
  const workspace = await mkdtemp(join(process.env.INTEGRITY_TEST_TMP ?? tmpdir(), 'integrity-test-'));
  t.after(() => rm(workspace, { recursive: true, force: true }));
  const folder = join(workspace, 'sample');
  const baseline = join(workspace, 'baseline.json');
  await mkdir(join(folder, 'nested'), { recursive: true });

  function run(action, target = baseline) {
    const result = spawnSync(process.execPath, [cli, action, folder, target], { encoding: 'utf8' });
    if (result.error) throw result.error;
    return result;
  }

  return { folder, baseline, run };
}

test('checks a clean folder and reports all three changes', async (t) => {
  const { folder, baseline, run } = await fixture(t);
  await writeFile(join(folder, 'nested', 'settings.txt'), 'original');
  await writeFile(join(folder, 'remove.txt'), '');
  assert.equal(run('init').status, 0);
  const recorded = JSON.parse(await readFile(baseline, 'utf8'));
  assert.equal(recorded.files['remove.txt'],
    'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
  const clean = run('check');
  assert.equal(clean.status, 0);
  assert.match(clean.stdout, /0 changes across 2 current files/);

  await writeFile(join(folder, 'nested', 'settings.txt'), 'modified');
  await writeFile(join(folder, 'add.txt'), 'new');
  await rm(join(folder, 'remove.txt'));
  const changed = run('check');
  assert.equal(changed.status, 1);
  assert.match(changed.stdout, /ADDED "add\.txt"/);
  assert.match(changed.stdout, /MODIFIED "nested\/settings\.txt"/);
  assert.match(changed.stdout, /MISSING "remove\.txt"/);
  assert.match(changed.stdout, /3 changes across 2 current files/);
});

test('preserves the original baseline and rejects an in-folder baseline', async (t) => {
  const { folder, run } = await fixture(t);
  const inside = run('init', join(folder, 'inside.json'));
  assert.equal(inside.status, 2);
  assert.match(inside.stderr, /outside the monitored folder/);

  assert.equal(run('init').status, 0);
  await writeFile(join(folder, 'added.txt'), 'new');
  assert.equal(run('init').status, 2);
  assert.match(run('check').stdout, /ADDED "added\.txt"/);
});

test('fails with an error for missing and malformed baselines', async (t) => {
  const { baseline, run } = await fixture(t);
  assert.equal(run('check').status, 2);
  await writeFile(baseline, '{"version":1,"algorithm":"sha256","files":{"x":"wrong"}}');
  const invalid = run('check');
  assert.equal(invalid.status, 2);
  assert.match(invalid.stderr, /Invalid SHA-256 digest/);
});
