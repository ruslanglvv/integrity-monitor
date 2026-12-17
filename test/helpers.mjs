import { spawnSync } from 'node:child_process';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

export const CLI = fileURLToPath(new URL('../bin/imon.mjs', import.meta.url));

export async function workspace(t) {
  const dir = await mkdtemp(join(process.env.IMON_TEST_TMP ?? tmpdir(), 'imon-test-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  return dir;
}

export function imon(args, env = {}) {
  const result = spawnSync(process.execPath, [CLI, ...args], {
    encoding: 'utf8',
    env: { ...process.env, IMON_KEY_PASSPHRASE: '', ...env },
  });
  if (result.error) throw result.error;
  return result;
}

export const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

export async function waitFor(predicate, { timeoutMs = 5000, stepMs = 50 } = {}) {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const value = await predicate();
    if (value) return value;
    if (Date.now() > deadline) throw new Error('Timed out waiting for condition.');
    await sleep(stepMs);
  }
}
