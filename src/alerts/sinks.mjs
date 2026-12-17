import { createHmac } from 'node:crypto';
import { createSocket } from 'node:dgram';
import { appendFile, mkdir, readFile } from 'node:fs/promises';
import { dirname } from 'node:path';
import { canonicalize, sha256 } from '../canonical.mjs';
import { severityRank } from '../policy.mjs';

const GENESIS = '0'.repeat(64);
const COLORS = { critical: '\x1b[1;41;97m', high: '\x1b[1;31m', medium: '\x1b[33m', low: '\x1b[36m', info: '\x1b[2m' };
const RESET = '\x1b[0m';

export function chainHash(previous, alert) {
  return sha256(`${previous}\n${canonicalize(alert)}`);
}

// Human-readable output for operators watching the agent.
export class ConsoleSink {
  constructor({ stream = process.stdout, color = process.stdout.isTTY } = {}) {
    this.stream = stream;
    this.color = color;
  }

  async send(alert) {
    if (alert.type === 'HEARTBEAT') return;
    const label = alert.severity.toUpperCase().padEnd(8);
    const head = this.color ? `${COLORS[alert.severity]}${label}${RESET}` : label;
    const lines = [`${alert.time} ${head} ${alert.title}`];
    if (alert.actor) lines.push(`    who:  ${alert.actor.summary}`);
    if (alert.actor?.command) lines.push(`    cmd:  ${alert.actor.command}`);
    if (alert.reasons?.length) lines.push(`    why:  ${alert.reasons.join('; ')}`);
    if (alert.tags?.length) lines.push(`    tags: ${alert.tags.join(', ')}`);
    this.stream.write(`${lines.join('\n')}\n`);
  }
}

// Append-only JSON Lines log. Each record carries the hash of the previous
// one, so deleting or editing a past alert breaks the chain (imon verify-log).
export class JsonlSink {
  constructor(path) {
    this.path = path;
    this.previous = GENESIS;
    this.pending = Promise.resolve();
  }

  async init() {
    await mkdir(dirname(this.path), { recursive: true });
    try {
      const lines = (await readFile(this.path, 'utf8')).trimEnd().split('\n').filter(Boolean);
      if (lines.length) this.previous = JSON.parse(lines.at(-1)).chain.hash;
    } catch (error) {
      if (error.code !== 'ENOENT') throw new Error(`Alert log ${this.path} is unreadable: ${error.message}`);
    }
  }

  send(alert) {
    if (alert.type === 'HEARTBEAT') return Promise.resolve();
    this.pending = this.pending.then(async () => {
      const hash = chainHash(this.previous, alert);
      await appendFile(this.path, `${JSON.stringify({ ...alert, chain: { prev: this.previous, hash } })}\n`, { mode: 0o600 });
      this.previous = hash;
    });
    return this.pending;
  }
}

export async function verifyAlertLog(path) {
  const lines = (await readFile(path, 'utf8')).split('\n').filter(Boolean);
  let previous = GENESIS;
  for (let i = 0; i < lines.length; i += 1) {
    let record;
    try {
      record = JSON.parse(lines[i]);
    } catch {
      return { ok: false, count: i, error: `line ${i + 1} is not valid JSON` };
    }
    const { chain, ...alert } = record;
    if (!chain || chain.prev !== previous) return { ok: false, count: i, error: `line ${i + 1}: link to previous record is broken (record removed or reordered)` };
    if (chainHash(previous, alert) !== chain.hash) return { ok: false, count: i, error: `line ${i + 1}: contents were modified` };
    previous = chain.hash;
  }
  return { ok: true, count: lines.length, head: previous };
}

// Pushes alerts to an HTTP collector (the alert console, a SOAR, a chat
// webhook). Requests are authenticated with HMAC-SHA256 over timestamp+body
// so the receiver can reject forged or replayed alerts. Failed deliveries
// are queued and retried with backoff.
export class WebhookSink {
  constructor(url, { secret, maxQueue = 1000, log = () => {} } = {}) {
    this.url = url;
    this.secret = secret;
    this.maxQueue = maxQueue;
    this.log = log;
    this.queue = [];
    this.backoffMs = 0;
    this.flushing = false;
  }

  static sign(secret, timestamp, body) {
    return `sha256=${createHmac('sha256', secret).update(`${timestamp}.${body}`).digest('hex')}`;
  }

  async post(alert) {
    const body = JSON.stringify(alert);
    const timestamp = String(Date.now());
    const headers = { 'content-type': 'application/json', 'x-imon-timestamp': timestamp };
    if (this.secret) headers['x-imon-signature'] = WebhookSink.sign(this.secret, timestamp, body);
    const response = await fetch(this.url, { method: 'POST', headers, body, signal: AbortSignal.timeout(5000) });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
  }

  send(alert) {
    if (alert.type === 'HEARTBEAT') {
      return this.post(alert).catch(() => {});
    }
    this.queue.push(alert);
    if (this.queue.length > this.maxQueue) this.queue.shift();
    return this.flush();
  }

  async flush() {
    if (this.flushing) return;
    this.flushing = true;
    try {
      while (this.queue.length) {
        try {
          await this.post(this.queue[0]);
          this.queue.shift();
          this.backoffMs = 0;
        } catch (error) {
          this.backoffMs = Math.min(30_000, (this.backoffMs || 500) * 2);
          this.log(`webhook delivery failed (${error.message}); ${this.queue.length} queued, retry in ${this.backoffMs} ms`);
          setTimeout(() => this.flush(), this.backoffMs).unref?.();
          return;
        }
      }
    } finally {
      this.flushing = false;
    }
  }
}

const SYSLOG_SEVERITY = { critical: 2, high: 3, medium: 4, low: 5, info: 6 };

// RFC 5424 over UDP, so any SIEM (Wazuh, Splunk, Elastic, rsyslog) can ingest alerts.
export class SyslogSink {
  constructor(target, { hostname = 'localhost', facility = 16 } = {}) {
    const [host, port = '514'] = target.split(':');
    this.host = host;
    this.port = Number(port);
    this.hostname = hostname;
    this.facility = facility;
    this.socket = createSocket('udp4');
    this.socket.unref();
  }

  send(alert) {
    if (alert.type === 'HEARTBEAT') return Promise.resolve();
    const priority = this.facility * 8 + (SYSLOG_SEVERITY[alert.severity] ?? 6);
    const message = `<${priority}>1 ${alert.time} ${this.hostname} imon ${process.pid} ${alert.type} - ${JSON.stringify(alert)}`;
    return new Promise((resolve) => this.socket.send(message, this.port, this.host, () => resolve()));
  }

  close() {
    this.socket.close();
  }
}

export class Dispatcher {
  constructor(sinks, { minSeverity = 'info', log = () => {} } = {}) {
    this.sinks = sinks;
    this.minRank = severityRank(minSeverity);
    this.log = log;
  }

  async send(alert) {
    if (alert.type !== 'HEARTBEAT' && severityRank(alert.severity) < this.minRank) return;
    await Promise.all(this.sinks.map((sink) => Promise.resolve(sink.send(alert)).catch((error) => {
      this.log(`${sink.constructor.name} failed: ${error.message}`);
    })));
  }

  close() {
    for (const sink of this.sinks) sink.close?.();
  }
}
