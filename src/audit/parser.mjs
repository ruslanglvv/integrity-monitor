import { isAbsolute, join, normalize } from 'node:path';

// Parses Linux audit log lines (auditd "ENRICHED" format) into records and
// groups the records of one kernel event (same timestamp:serial).
const HEADER = /^type=(\S+) msg=audit\((\d+)\.(\d+):(\d+)\):\s?(.*)$/;
const FIELD = /([A-Za-z_][\w-]*)=("[^"]*"|'[^']*'|\S+)/g;
const TEXT_FIELDS = new Set(['name', 'proctitle', 'exe', 'comm', 'cwd', 'acct', 'hostname', 'addr', 'terminal', 'key']);

// auditd writes "untrusted" strings either quoted ("...") or, if they contain
// spaces or control characters, as a bare hex string.
export function decodeValue(raw, key) {
  if (raw === undefined) return undefined;
  if (raw.startsWith('"') && raw.endsWith('"')) return raw.slice(1, -1);
  if (raw.startsWith("'") && raw.endsWith("'")) return raw.slice(1, -1);
  if (TEXT_FIELDS.has(key) && raw !== '(null)' && /^[0-9A-F]+$/.test(raw) && raw.length % 2 === 0) {
    return Buffer.from(raw, 'hex').toString('utf8').replace(/\0/g, ' ').trim();
  }
  return raw;
}

export function parseFields(text) {
  const fields = {};
  for (const [, key, raw] of text.matchAll(FIELD)) {
    if (!(key in fields)) fields[key] = decodeValue(raw, key);
  }
  return fields;
}

export function parseLine(line) {
  const match = HEADER.exec(line.trimEnd());
  if (!match) return null;
  const [, type, seconds, millis, serial, rest] = match;
  // Enriched logs append interpreted values (names, syscall) after 0x1D.
  const [raw, enriched = ''] = rest.split('\x1d');
  return {
    type,
    time: Number(seconds) * 1000 + Number(millis.slice(0, 3).padEnd(3, '0')),
    serial: Number(serial),
    fields: parseFields(raw),
    enriched: parseFields(enriched),
  };
}

const number = (value) => (value === undefined ? undefined : Number(value));

function resolveName(name, cwd) {
  if (!name || name === '(null)') return null;
  const absolute = isAbsolute(name) ? normalize(name) : cwd ? normalize(join(cwd, name)) : null;
  return absolute && absolute.length > 1 ? absolute.replace(/\/+$/, '') : absolute;
}

// Condenses the records of one syscall event into the facts we report.
export function summarizeEvent(records) {
  const syscall = records.find((record) => record.type === 'SYSCALL');
  if (!syscall) return null;
  const f = syscall.fields;
  const cwd = records.find((record) => record.type === 'CWD')?.fields.cwd;
  const title = records.find((record) => record.type === 'PROCTITLE')?.fields.proctitle;
  return {
    time: syscall.time,
    serial: syscall.serial,
    syscall: syscall.enriched.SYSCALL ?? f.syscall,
    success: f.success,
    pid: number(f.pid),
    ppid: number(f.ppid),
    uid: number(f.uid),
    euid: number(f.euid),
    auid: number(f.auid),
    ses: number(f.ses),
    tty: f.tty,
    comm: f.comm,
    exe: f.exe,
    key: f.key,
    cwd,
    command: title,
    paths: records
      .filter((record) => record.type === 'PATH')
      .map((record) => ({
        name: resolveName(record.fields.name, cwd),
        nametype: record.fields.nametype,
        inode: record.fields.inode,
      }))
      .filter((path) => path.name),
  };
}

const SESSION_TYPES = new Set(['USER_LOGIN', 'USER_START', 'LOGIN', 'USER_AUTH', 'CRED_ACQ']);

// Login/session records carry the remote address of an SSH session; the
// session id (ses) then links later syscalls back to that login.
export function sessionInfo(record) {
  if (!SESSION_TYPES.has(record.type)) return null;
  const ses = number(record.fields.ses);
  if (ses === undefined || ses === 4294967295) return null;
  const inner = parseFields(record.fields.msg ?? '');
  const addr = inner.addr && inner.addr !== '?' ? inner.addr : undefined;
  return {
    ses,
    addr,
    terminal: inner.terminal && inner.terminal !== '?' ? inner.terminal : undefined,
    exe: inner.exe,
    auid: number(record.fields.auid),
  };
}
