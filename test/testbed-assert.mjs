// Gate for the end-to-end testbed: fetches the alerts the console received and
// asserts that every attack scenario produced the detection it should, with
// the right severity and (for host-level actions) auditd attribution.
// Exit 0 if all expectations are met, 1 otherwise.
const base = process.env.CONSOLE_URL ?? 'http://127.0.0.1:8080';
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

let events = [];
const has = (predicate) => events.find(predicate);
const bySeverity = (severity) => events.filter((e) => e.severity === severity);

const expectations = [
  {
    name: 'web shell detected under /var/www/html',
    ok: () => has((e) => e.type === 'FILE_CHANGE' && e.path?.endsWith('/shell.sh') && e.severity === 'high'),
  },
  {
    name: 'web shell attributed to the web-app user',
    ok: () => has((e) => e.path?.endsWith('/shell.sh') && e.actor?.user === 'www-data'),
  },
  {
    name: "root authorized_keys change is critical",
    ok: () => has((e) => e.path === '/root/.ssh/authorized_keys' && e.severity === 'critical'),
  },
  {
    name: 'SSH-key change attributed to deploy from the attacker IP',
    ok: () => has((e) => e.path === '/root/.ssh/authorized_keys' && e.actor?.loginUser === 'deploy' && e.actor?.sourceAddress === '172.30.0.20'),
  },
  {
    name: 'sudoers backdoor detected (privilege escalation)',
    ok: () => has((e) => e.path?.startsWith('/etc/sudoers.d/') && e.severity === 'critical'),
  },
  {
    name: 'cron persistence detected',
    ok: () => has((e) => e.path === '/etc/cron.d/backup' && e.severity === 'high' && e.tags?.includes('T1053.003')),
  },
  {
    name: 'ld.so.preload hijack detected',
    ok: () => has((e) => e.path === '/etc/ld.so.preload' && e.severity === 'critical' && e.tags?.includes('T1574.006')),
  },
  {
    name: 'timestomping detected on /etc/profile',
    ok: () => has((e) => e.path === '/etc/profile' && e.changes?.includes('timestomp')),
  },
  {
    name: 'setuid on a system binary is critical',
    ok: () => has((e) => e.path?.endsWith('/imon-service') && e.severity === 'critical' && e.tags?.includes('T1548.001')),
  },
  {
    name: 'baseline tampering rejected',
    ok: () => has((e) => e.type === 'BASELINE_TAMPERED'),
  },
  {
    name: 'baseline rollback rejected',
    ok: () => has((e) => e.type === 'BASELINE_ROLLBACK'),
  },
  {
    name: 'trust-anchor removal detected',
    ok: () => has((e) => e.type === 'TRUST_ANCHOR_MODIFIED'),
  },
  {
    name: 'console raised a dead-man alert after the agent was killed',
    ok: () => has((e) => e.type === 'AGENT_SILENT' && e.source === 'console'),
  },
];

// Most detections are near-instant; the dead-man silence alert only fires a
// few heartbeat intervals after the agent is killed, so poll for up to ~60s.
const deadline = Date.now() + 60_000;
for (;;) {
  events = await fetch(`${base}/api/events`).then((r) => r.json());
  if (expectations.every((expectation) => expectation.ok()) || Date.now() > deadline) break;
  await sleep(2000);
}

let failed = 0;
for (const expectation of expectations) {
  const pass = Boolean(expectation.ok());
  if (!pass) failed += 1;
  process.stdout.write(`${pass ? 'PASS' : 'FAIL'}  ${expectation.name}\n`);
}

process.stdout.write(`\n${events.length} alerts received: ` +
  `${bySeverity('critical').length} critical, ${bySeverity('high').length} high, ${bySeverity('medium').length} medium.\n`);

if (failed) {
  process.stdout.write(`\n${failed} expectation(s) not met.\n`);
  process.exit(1);
}
process.stdout.write('\nAll detections fired as expected.\n');
