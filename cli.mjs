import { compare, loadBaseline, preparePaths, saveBaseline, scan } from './monitor.mjs';

async function run([action, directory, baseline, ...extra]) {
  if (!['init', 'check'].includes(action) || !directory || !baseline || extra.length) {
    throw new Error('Usage: node cli.mjs <init|check> <folder> <baseline.json>');
  }

  const { root, target } = await preparePaths(directory, baseline);
  if (action === 'init') {
    const files = await scan(root);
    await saveBaseline(target, files);
    console.log(`Saved baseline for ${files.size} files.`);
    return 0;
  }

  const expected = await loadBaseline(target);
  const current = await scan(root);
  const changes = compare(expected, current);
  for (const { status, path } of changes) console.log(`${status} ${JSON.stringify(path)}`);
  console.log(`${changes.length} changes across ${current.size} current files.`);
  return changes.length ? 1 : 0;
}

try {
  process.exitCode = await run(process.argv.slice(2));
} catch (error) {
  console.error(error.message);
  process.exitCode = 2;
}
