import { spawnSync } from 'node:child_process';
import { FileTail } from './tail.mjs';
import { parseLine, sessionInfo, summarizeEvent } from './parser.mjs';
import { NameResolver, UNSET_ID } from '../names.mjs';

const RULE_KEY = 'imon';
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function auditctl(args) {
  const result = spawnSync('auditctl', args, { encoding: 'utf8' });
  return { ok: result.status === 0, output: `${result.stdout ?? ''}${result.stderr ?? ''}`.trim(), error: result.error };
}

// Answers "who changed this file?" using the Linux audit subsystem.
// The agent installs watch rules (-w <path> -p wa) for every monitored root,
// follows the audit log, and when a change is detected looks for the most
// recent write/attribute syscall that touched that exact path.
export class AuditAttribution {
  constructor({ logPath = '/var/log/audit/audit.log', retentionMs = 15 * 60 * 1000, names = new NameResolver(), log = () => {} } = {}) {
    this.logPath = logPath;
    this.retentionMs = retentionMs;
    this.names = names;
    this.log = log;
    this.events = new Map();
    this.sessions = new Map();
    this.watched = [];
  }

  // Returns null when auditing works, otherwise the reason it cannot be used.
  static unavailableReason() {
    if (process.platform !== 'linux') return 'auditd attribution requires Linux';
    if (process.getuid?.() !== 0) return 'auditd attribution requires root';
    const status = auditctl(['-s']);
    if (status.error) return 'auditctl not installed';
    if (!status.ok) return `auditctl failed: ${status.output}`;
    if (/enabled 0/.test(status.output)) {
      const enable = auditctl(['-e', '1']);
      if (!enable.ok) return 'kernel auditing is disabled and could not be enabled';
    }
    if (/pid 0\b/.test(auditctl(['-s']).output)) return 'auditd daemon is not running';
    return null;
  }

  async start(paths) {
    this.tail = new FileTail(this.logPath, (line) => this.ingest(line));
    await this.tail.start({ fromEnd: true });
    this.installRules(paths);
    this.pruneTimer = setInterval(() => this.prune(), 30_000);
    this.pruneTimer.unref?.();
  }

  installRules(paths) {
    auditctl(['-D', '-k', RULE_KEY]);
    this.watched = [];
    for (const path of paths) {
      const result = auditctl(['-w', path, '-p', 'wa', '-k', RULE_KEY]);
      if (result.ok || /exists/i.test(result.output)) this.watched.push(path);
      else this.log(`audit rule for ${path} not installed: ${result.output}`);
    }
  }

  stop() {
    this.tail?.stop();
    clearInterval(this.pruneTimer);
    auditctl(['-D', '-k', RULE_KEY]);
  }

  ingest(line) {
    const record = parseLine(line);
    if (!record) return;
    const session = sessionInfo(record);
    if (session) {
      const known = this.sessions.get(session.ses) ?? {};
      this.sessions.set(session.ses, {
        ...known,
        ...Object.fromEntries(Object.entries(session).filter(([, value]) => value !== undefined)),
        seen: record.time,
      });
    }
    const id = `${record.time}:${record.serial}`;
    const event = this.events.get(id) ?? { time: record.time, records: [] };
    event.records.push(record);
    event.summary = undefined;
    this.events.set(id, event);
  }

  prune() {
    const cutoff = Date.now() - this.retentionMs;
    for (const [id, event] of this.events) if (event.time < cutoff) this.events.delete(id);
    for (const [ses, info] of this.sessions) if (info.seen < cutoff - 6 * 60 * 60 * 1000) this.sessions.delete(ses);
  }

  find(path, around, windowMs) {
    let best = null;
    for (const event of this.events.values()) {
      if (event.time > around + 2000 || event.time < around - windowMs) continue;
      event.summary ??= summarizeEvent(event.records);
      const summary = event.summary;
      if (!summary || summary.key !== RULE_KEY) continue;
      const touches = summary.paths.some((item) => item.name === path && item.nametype !== 'PARENT');
      if (!touches) continue;
      if (!best || summary.time > best.time || (summary.time === best.time && summary.serial > best.serial)) best = summary;
    }
    return best;
  }

  // Audit records are written slightly after inotify fires, so wait briefly.
  async lookup(path, around = Date.now(), { windowMs = 30_000, waitMs = 1500 } = {}) {
    const deadline = Date.now() + waitMs;
    for (;;) {
      await this.tail?.poll();
      const summary = this.find(path, around, windowMs);
      if (summary || Date.now() >= deadline) return summary ? this.actorFrom(summary) : null;
      await sleep(150);
    }
  }

  actorFrom(summary) {
    const session = summary.ses !== undefined && summary.ses !== UNSET_ID ? this.sessions.get(summary.ses) : undefined;
    const actor = {
      source: 'auditd',
      user: this.names.user(summary.uid),
      uid: summary.uid,
      effectiveUser: this.names.user(summary.euid),
      loginUser: this.names.user(summary.auid),
      auid: summary.auid === UNSET_ID ? null : summary.auid,
      session: summary.ses === UNSET_ID ? null : summary.ses,
      sourceAddress: session?.addr ?? null,
      terminal: summary.tty && summary.tty !== '(none)' ? summary.tty : null,
      pid: summary.pid,
      ppid: summary.ppid,
      process: summary.comm,
      exe: summary.exe,
      command: summary.command,
      syscall: summary.syscall,
      auditEvent: `${(summary.time / 1000).toFixed(3)}:${summary.serial}`,
    };
    actor.summary = describeActor(actor);
    return actor;
  }
}

export function describeActor(actor) {
  if (!actor || actor.source !== 'auditd') return actor?.reason ?? 'unknown actor';
  const who = actor.loginUser && actor.loginUser !== actor.effectiveUser
    ? `${actor.loginUser} (acting as ${actor.effectiveUser})`
    : actor.effectiveUser ?? actor.user;
  const from = actor.sourceAddress ? ` from ${actor.sourceAddress}` : '';
  const session = actor.session !== null && actor.session !== undefined ? ` [session ${actor.session}]` : '';
  return `${who}${from} via ${actor.exe ?? actor.process} (pid ${actor.pid})${session}`;
}
