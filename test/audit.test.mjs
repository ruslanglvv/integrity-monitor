import assert from 'node:assert/strict';
import { appendFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { test } from 'node:test';
import { decodeValue, parseLine, summarizeEvent } from '../src/audit/parser.mjs';
import { AuditAttribution, describeActor } from '../src/audit/attribution.mjs';
import { NameResolver } from '../src/names.mjs';
import { workspace } from './helpers.mjs';

const GS = '\x1d';
// Records in auditd's ENRICHED log format, shaped like the ones the testbed produces:
// user "deploy" logs in over SSH from 172.30.0.20, runs `sudo tee -a` on
// /root/.ssh/authorized_keys, so the effective user is root but the login
// user (auid) stays deploy.
const LOG = [
  `type=USER_LOGIN msg=audit(1797510000.100:200): pid=900 uid=0 auid=1001 ses=7 subj=unconfined msg='op=login id=1001 exe="/usr/sbin/sshd" hostname=172.30.0.20 addr=172.30.0.20 terminal=/dev/pts/0 res=success'${GS}UID="root" AUID="deploy" ID="deploy"`,
  `type=SYSCALL msg=audit(1797510005.250:210): arch=c00000b7 syscall=56 success=yes exit=3 a0=ffffff9c a1=aaaa a2=441 a3=1b6 items=2 ppid=950 pid=951 auid=1001 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=pts0 ses=7 comm="tee" exe="/usr/bin/tee" key="imon"${GS}ARCH=aarch64 SYSCALL=openat AUID="deploy" UID="root" GID="root" EUID="root"`,
  'type=CWD msg=audit(1797510005.250:210): cwd="/home/deploy"',
  'type=PATH msg=audit(1797510005.250:210): item=0 name="/root/.ssh/" inode=100 dev=00:3f mode=040700 ouid=0 ogid=0 rdev=00:00 nametype=PARENT',
  'type=PATH msg=audit(1797510005.250:210): item=1 name="/root/.ssh/authorized_keys" inode=101 dev=00:3f mode=0100600 ouid=0 ogid=0 rdev=00:00 nametype=NORMAL',
  'type=PROCTITLE msg=audit(1797510005.250:210): proctitle=746565002D61002F726F6F742F2E7373682F617574686F72697A65645F6B657973',
  // A relative path written from /etc by an unrelated process, no login session.
  `type=SYSCALL msg=audit(1797510006.000:211): arch=c00000b7 syscall=56 success=yes exit=3 items=2 ppid=1 pid=60 auid=4294967295 uid=33 gid=33 euid=33 suid=33 fsuid=33 egid=33 sgid=33 fsgid=33 tty=(none) ses=4294967295 comm="sh" exe="/usr/bin/dash" key="imon"${GS}ARCH=aarch64 SYSCALL=openat`,
  'type=CWD msg=audit(1797510006.000:211): cwd="/var/www/html"',
  'type=PATH msg=audit(1797510006.000:211): item=0 name="./" inode=5 dev=00:3f mode=040755 ouid=0 ogid=0 rdev=00:00 nametype=PARENT',
  'type=PATH msg=audit(1797510006.000:211): item=1 name="shell.php" inode=6 dev=00:3f mode=0100644 ouid=33 ogid=33 rdev=00:00 nametype=CREATE',
  'type=PROCTITLE msg=audit(1797510006.000:211): proctitle="sh"',
];

test('audit lines are parsed, including hex-encoded and enriched values', () => {
  const record = parseLine(LOG[1]);
  assert.equal(record.type, 'SYSCALL');
  assert.equal(record.time, 1797510005250);
  assert.equal(record.serial, 210);
  assert.equal(record.fields.exe, '/usr/bin/tee');
  assert.equal(record.fields.key, 'imon');
  assert.equal(record.enriched.SYSCALL, 'openat');
  assert.equal(decodeValue('746565002D61', 'proctitle'), 'tee -a');
  assert.equal(decodeValue('0', 'uid'), '0');
  assert.equal(parseLine('garbage'), null);
});

test('one event is condensed into who, what process and which paths', () => {
  const summary = summarizeEvent(LOG.slice(1, 6).map(parseLine));
  assert.equal(summary.syscall, 'openat');
  assert.equal(summary.uid, 0);
  assert.equal(summary.auid, 1001);
  assert.equal(summary.ses, 7);
  assert.equal(summary.command, 'tee -a /root/.ssh/authorized_keys');
  assert.deepEqual(summary.paths.map((p) => p.name), ['/root/.ssh', '/root/.ssh/authorized_keys']);
  const relative = summarizeEvent(LOG.slice(6).map(parseLine));
  assert.deepEqual(relative.paths.map((p) => p.name), ['/var/www/html', '/var/www/html/shell.php']);
});

test('attribution links a file change to the login user, process and SSH source', async (t) => {
  const dir = await workspace(t);
  const passwd = join(dir, 'passwd');
  await writeFile(passwd, 'root:x:0:0::/root:/bin/bash\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\ndeploy:x:1001:1001::/home/deploy:/bin/bash\n');
  const attribution = new AuditAttribution({ logPath: join(dir, 'audit.log'), names: new NameResolver({ passwd, group: passwd }) });
  for (const line of LOG) attribution.ingest(line);

  const actor = await attribution.lookup('/root/.ssh/authorized_keys', 1797510005400, { waitMs: 0 });
  assert.equal(actor.loginUser, 'deploy');
  assert.equal(actor.effectiveUser, 'root');
  assert.equal(actor.sourceAddress, '172.30.0.20');
  assert.equal(actor.session, 7);
  assert.equal(actor.exe, '/usr/bin/tee');
  assert.equal(actor.summary, 'deploy (acting as root) from 172.30.0.20 via /usr/bin/tee (pid 951) [session 7]');

  const web = await attribution.lookup('/var/www/html/shell.php', 1797510006100, { waitMs: 0 });
  assert.equal(web.user, 'www-data');
  assert.equal(web.loginUser, null);
  assert.equal(describeActor(web), 'www-data via /usr/bin/dash (pid 60)');

  // Outside the time window, or a path nobody touched: no attribution.
  assert.equal(await attribution.lookup('/root/.ssh/authorized_keys', 1797510900000, { waitMs: 0 }), null);
  assert.equal(await attribution.lookup('/etc/hosts', 1797510005400, { waitMs: 0 }), null);
});

test('the log follower picks up lines appended after start', async (t) => {
  const dir = await workspace(t);
  const log = join(dir, 'audit.log');
  await writeFile(log, `${LOG[0]}\n`);
  const attribution = new AuditAttribution({ logPath: log });
  const { FileTail } = await import('../src/audit/tail.mjs');
  attribution.tail = new FileTail(log, (line) => attribution.ingest(line));
  await attribution.tail.start({ fromEnd: true });
  t.after(() => attribution.tail.stop());
  await appendFile(log, `${LOG.slice(1, 6).join('\n')}\n`);
  const actor = await attribution.lookup('/root/.ssh/authorized_keys', 1797510005300, { waitMs: 2000 });
  assert.equal(actor.exe, '/usr/bin/tee');
  // The login record was before the start offset, so the source address is unknown.
  assert.equal(actor.sourceAddress, null);
});
