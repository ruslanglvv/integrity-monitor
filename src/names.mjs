import { readFileSync } from 'node:fs';

export const UNSET_ID = 4294967295;

// Resolves numeric uid/gid to names from /etc/passwd and /etc/group.
// Re-reads at most every few seconds so newly created accounts show up.
export class NameResolver {
  constructor({ passwd = '/etc/passwd', group = '/etc/group', ttlMs = 5000 } = {}) {
    this.files = { passwd, group };
    this.ttlMs = ttlMs;
    this.loadedAt = 0;
    this.users = new Map();
    this.groups = new Map();
  }

  refresh() {
    if (Date.now() - this.loadedAt < this.ttlMs) return;
    this.loadedAt = Date.now();
    this.users = NameResolver.parse(this.files.passwd);
    this.groups = NameResolver.parse(this.files.group);
  }

  static parse(path) {
    const map = new Map();
    try {
      for (const line of readFileSync(path, 'utf8').split('\n')) {
        const [name, , id] = line.split(':');
        if (name && id !== undefined && /^\d+$/.test(id)) map.set(Number(id), name);
      }
    } catch {
      // Non-Linux hosts: fall back to numeric ids.
    }
    return map;
  }

  user(uid) {
    if (uid === undefined || uid === null || Number(uid) === UNSET_ID) return null;
    this.refresh();
    return this.users.get(Number(uid)) ?? String(uid);
  }

  group(gid) {
    if (gid === undefined || gid === null) return null;
    this.refresh();
    return this.groups.get(Number(gid)) ?? String(gid);
  }
}
