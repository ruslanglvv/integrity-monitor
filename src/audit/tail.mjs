import { open, stat } from 'node:fs/promises';

// Follows a growing log file (like `tail -F`), surviving truncation and rotation.
export class FileTail {
  constructor(path, onLine, { intervalMs = 150 } = {}) {
    this.path = path;
    this.onLine = onLine;
    this.intervalMs = intervalMs;
    this.position = 0;
    this.inode = null;
    this.remainder = '';
    this.busy = false;
  }

  async start({ fromEnd = true } = {}) {
    try {
      const info = await stat(this.path);
      this.inode = info.ino;
      this.position = fromEnd ? info.size : 0;
    } catch {
      this.position = 0;
    }
    this.timer = setInterval(() => this.poll(), this.intervalMs);
    this.timer.unref?.();
  }

  async poll() {
    if (this.busy) return;
    this.busy = true;
    try {
      const info = await stat(this.path);
      if (info.ino !== this.inode || info.size < this.position) {
        this.inode = info.ino;
        this.position = 0;
        this.remainder = '';
      }
      if (info.size > this.position) {
        const handle = await open(this.path, 'r');
        try {
          const length = info.size - this.position;
          const buffer = Buffer.alloc(length);
          const { bytesRead } = await handle.read(buffer, 0, length, this.position);
          this.position += bytesRead;
          const lines = (this.remainder + buffer.subarray(0, bytesRead).toString('utf8')).split('\n');
          this.remainder = lines.pop();
          for (const line of lines) if (line) this.onLine(line);
        } finally {
          await handle.close();
        }
      }
    } catch {
      // File temporarily missing during rotation; try again next tick.
    } finally {
      this.busy = false;
    }
  }

  stop() {
    clearInterval(this.timer);
  }
}
