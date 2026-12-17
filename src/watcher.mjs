import { EventEmitter } from 'node:events';
import { watch } from 'node:fs';
import { lstat, readdir } from 'node:fs/promises';
import { basename, dirname, join } from 'node:path';
import { isUnder } from './policy.mjs';

// Real-time change notification. On Linux, fs.watch is backed by inotify:
// one watch per directory, so new subdirectories are picked up as they appear.
// Emits 'change' with the absolute path that was touched. Events are hints,
// not verdicts: the agent re-reads the path and compares it to the baseline.
export class TreeWatcher extends EventEmitter {
  constructor(roots, { isExcluded = () => false, inScope = () => true } = {}) {
    super();
    this.roots = roots;
    this.isExcluded = isExcluded;
    this.inScope = inScope;
    this.watchers = new Map();
  }

  async start() {
    for (const root of this.roots) {
      let stats = null;
      try {
        stats = await lstat(root);
      } catch {
        // Root missing: watch its parent so its creation is noticed.
      }
      if (stats?.isDirectory()) await this.watchTree(root);
      else this.watchDirectory(dirname(root));
    }
  }

  async watchTree(directory) {
    if (this.isExcluded(directory)) return;
    this.watchDirectory(directory);
    let names = [];
    try {
      names = await readdir(directory, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of names) {
      if (entry.isDirectory()) await this.watchTree(join(directory, entry.name));
    }
  }

  watchDirectory(directory) {
    if (this.watchers.has(directory)) return;
    let watcher;
    try {
      watcher = watch(directory, { persistent: true }, (event, name) => this.onEvent(directory, name));
    } catch (error) {
      this.emit('warning', `cannot watch ${directory}: ${error.message}`);
      return;
    }
    watcher.on('error', () => this.unwatch(directory));
    this.watchers.set(directory, watcher);
  }

  unwatch(directory) {
    for (const [path, watcher] of this.watchers) {
      if (isUnder(path, directory)) {
        watcher.close();
        this.watchers.delete(path);
      }
    }
  }

  onEvent(directory, name) {
    const path = name ? join(directory, name.toString()) : directory;
    // An event without a child name (or naming the directory itself) means the
    // directory's own attributes changed.
    const touched = !name || name.toString() === basename(directory) ? [directory, path] : [path];
    for (const candidate of touched) {
      if (this.inScope(candidate) && !this.isExcluded(candidate)) this.emit('change', candidate);
    }
    // A new subdirectory needs its own watch; a removed one is cleaned up.
    lstat(path).then(
      (stats) => {
        if (stats.isDirectory() && this.inScope(path)) this.watchTree(path);
      },
      () => this.unwatch(path),
    );
  }

  close() {
    for (const watcher of this.watchers.values()) watcher.close();
    this.watchers.clear();
  }

  get size() {
    return this.watchers.size;
  }
}
