import { spawnSync } from 'node:child_process';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const cli = fileURLToPath(new URL('./cli.mjs', import.meta.url));
const workspace = await mkdtemp(join(process.argv[2] ?? tmpdir(), 'integrity-demo-'));
const folder = join(workspace, 'sample');
const baseline = join(workspace, 'baseline.json');

function run(label, action, expectedStatus) {
  console.log('\n' + label);
  const result = spawnSync(process.execPath, [cli, action, folder, baseline], { encoding: 'utf8' });
  if (result.error) throw result.error;
  process.stdout.write(result.stdout);
  process.stderr.write(result.stderr);
  console.log('Exit code:', result.status);
  if (result.status !== expectedStatus) throw new Error('Unexpected exit code.');
}

try {
  await mkdir(folder);
  await writeFile(join(folder, 'settings.txt'), 'mode=normal\n');
  await writeFile(join(folder, 'inventory.txt'), 'laptop\n');
  run('1. Create a baseline from two sample files', 'init', 0);
  console.log('Baseline JSON:');
  process.stdout.write(await readFile(baseline, 'utf8'));
  run('2. Check the unchanged folder', 'check', 0);
  await writeFile(join(folder, 'settings.txt'), 'mode=maintenance\n');
  await writeFile(join(folder, 'notes.txt'), 'Maintenance window\n');
  await rm(join(folder, 'inventory.txt'));
  run('3. Check after adding, modifying and deleting a file', 'check', 1);
  await writeFile(baseline, JSON.stringify({
    version: 1,
    algorithm: 'sha256',
    files: { 'settings.txt': 'invalid-digest' },
  }));
  run('4. Reject a baseline with an invalid digest', 'check', 2);
} finally {
  await rm(workspace, { recursive: true, force: true });
}
