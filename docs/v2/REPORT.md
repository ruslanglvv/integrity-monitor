# Integrity Monitor — Project Report

**Course:** Network and Cyber Security · Group Project · Security Engineering\
**Team:** Babak Huseynov, Ruslan Golovanov, Leonid Kalutskih, Aitemir Melisov\
**Repository:** https://github.com/ruslanglvv/integrity-monitor\
**Demo video:** [Google Drive folder](https://drive.google.com/drive/folders/1StQWLA4lZ8T_L5Vu5A5sM8FUSqug8q3X?usp=sharing)

> This is version 2 of the project. Version 1 (a command-line directory hasher,
> preserved in [`docs/v1/`](../v1)) was approved on condition that we extend it.
> The TA asked for five additions: real-time monitoring, cryptographic
> protection of the baseline, file-metadata monitoring, attribution of *who*
> changed a file, and security alerting. This report describes how we built all
> five and validated them against live attacks in an isolated testbed.

---

## I. Goal and tasks

### Problem

A file integrity monitor (FIM) answers one question an operator cannot answer by
eye on a busy server: *has anything on this system changed that should not
have?* Attackers who gain a foothold modify files to persist (SSH keys, cron,
systemd units), escalate privilege (sudoers, setuid binaries), hijack execution
(`/etc/ld.so.preload`), or plant web shells. A good FIM turns each of those into
a specific, attributed, actionable alert — and resists being switched off or
fooled once the attacker has root.

### Goal

Build a host-based FIM for Linux that:

1. detects changes to watched files **in real time**, not just on a manual scan;
2. protects its own **baseline cryptographically**, so that gaining root on the
   monitored host is not enough to forge, roll back or disable the trusted
   reference undetected;
3. records **file metadata** (type, permissions, owner, group, symlink target,
   timestamps) and not only content hashes, and recognises dangerous metadata
   changes (setuid, world-writable, timestomping);
4. attributes every change to the **user and process** responsible, including
   the SSH source address of a remote session;
5. **alerts** on changes with a severity and MITRE ATT&CK mapping, over several
   channels, with a tamper-evident record.

The proof of concept succeeds when, in an isolated testbed, a scripted intrusion
produces the correct alert for every action — with the right severity and the
right attribution — and every attempt to tamper with the monitor itself is
detected rather than silently succeeding.

### Team responsibilities

| Member | Area of responsibility | Main modules |
|---|---|---|
| **Babak Huseynov** | Scanner and real-time watcher; metadata model; change detection and severity/ATT&CK classification | [`scanner.mjs`](../../src/scanner.mjs), [`watcher.mjs`](../../src/watcher.mjs), [`diff.mjs`](../../src/diff.mjs) |
| **Ruslan Golovanov** | Cryptographic baseline: Ed25519 signing, version chain, proposal/sign/approve workflow, rollback & anchor protection | [`keys.mjs`](../../src/keys.mjs), [`baseline.mjs`](../../src/baseline.mjs), [`cli.mjs`](../../src/cli.mjs) |
| **Leonid Kalutskih** | Attribution via the Linux audit subsystem: rule install, log tailing, parsing and event correlation | [`audit/`](../../src/audit) |
| **Aitemir Melisov** | Alerting and the console: alert model, sinks, dashboard, dead-man switch; the attack testbed, CI and this report | [`alerts/`](../../src/alerts), [`console/`](../../console), [`testbed/`](../../testbed) |

The agent ([`agent.mjs`](../../src/agent.mjs)) integrates all four areas and was
written jointly.

---

## II. Methodology and architecture

### Threat model

The design follows from an explicit threat model: who the attacker is, what
they can do, and what must stay trustworthy even then.

**Assets.** The integrity of a defined set of sensitive files on a Linux host
(`/etc`, SSH `authorized_keys`, `sudoers`, cron and systemd units,
`/etc/ld.so.preload`, local binaries, the web root), and the integrity of the
monitoring evidence itself (the baseline and the alert record).

**Adversary.** A remote attacker who obtains code execution on the host and can
escalate to **root** — for example through the vulnerable web application in the
testbed, followed by use of phished operator credentials and `sudo`. We assume the
attacker can read and write any file on the host once root, including the
baseline on disk, the agent's binary, and the trust anchor.

**Trust boundary.** The **signing key** is the root of trust and lives only on
the administrator's workstation (the `admin` station in the testbed). It is *never*
placed on the monitored host. The host holds only the **public** key (the trust
anchor). The alert **console** is a separate host that receives alerts out of
band and keeps its own copy.

**What the auditor may trust.** A baseline is trustworthy only if it carries a
valid Ed25519 signature from the administrator's key and a sequence number not
lower than the last one seen. An alert is trustworthy on the console only if it
arrives with a valid HMAC over a recent timestamp. The analyst trusts the
console's record, not any single host's local files.

**In scope (must be detected):** content changes; metadata changes (permissions,
owner, group, type, symlink target); timestamp manipulation to hide an edit;
creation and deletion of watched files; forging the baseline; rolling the
baseline back to an older signed version; replacing or deleting the trust
anchor; and stopping or killing the agent.

**Out of scope / assumptions:** the administrator's workstation and signing key
are not compromised; the kernel and auditd are trusted while the agent runs; an
attacker with root can of course stop the agent — our requirement is that doing
so is *detected*, not that it is prevented; we do not defend against a kernel
rootkit that lies to both auditd and the agent.

### How each attacker goal maps to a detection

| Attacker goal (MITRE ATT&CK) | Example action in the testbed | Detection |
|---|---|---|
| Web shell (T1505.003) | write `/var/www/html/shell.sh` via command injection | new file in web root, HIGH |
| Account manipulation / persistence (T1098.004) | append key to `/root/.ssh/authorized_keys` | content change on a critical path, CRITICAL |
| Privilege escalation (T1548.003) | drop `/etc/sudoers.d/90-deploy` | new file in sudoers.d, CRITICAL |
| Scheduled task persistence (T1053.003) | write `/etc/cron.d/backup` | new cron file, HIGH |
| Hijack execution flow (T1574.006) | write `/etc/ld.so.preload` | content on a critical path, CRITICAL |
| Privilege escalation via setuid (T1548.001) | `chmod 4755` a binary | permission change sets setuid bit, CRITICAL |
| Indicator removal / timestomp (T1070.006) | edit `/etc/profile`, reset its mtime | content changed but mtime not advanced, HIGH |
| Stored data manipulation — forge the baseline (T1565.001) | corrupt a hash in `baseline.json` | signature no longer verifies, CRITICAL |
| Impair defenses — roll the baseline back | replace baseline with an older signed version | sequence number went backwards, CRITICAL |
| Impair defenses — remove the trust anchor (T1562.001) | delete `admin.pub` | anchor digest changed, CRITICAL |
| Impair defenses — kill the monitor (T1562.001) | `kill -9` the agent | console dead-man switch, CRITICAL |

### Infrastructure

The testbed is four Docker containers on an isolated bridge network
(`172.30.0.0/24`), built from one image with four targets ([`testbed/Dockerfile`](../../testbed/Dockerfile),
[`testbed/docker-compose.yml`](../../testbed/docker-compose.yml)):

- **target (`web01`, 172.30.0.10)** — the monitored server: SSH, sudo, cron, a
  deliberately vulnerable "network diagnostics" web app (command injection,
  CWE-78, the attacker's foothold), auditd, and the `imon` agent.
- **attacker (`kali`, 172.30.0.20)** — reaches the target only over the network,
  the way a real intruder would; runs the four attack scenarios.
- **console (172.30.0.5)** — the alert console: webhook receiver + live
  dashboard, with its own storage and a dead-man switch.
- **admin** — the offline signing station; holds the private key on a volume
  that is never mounted into the target, and has `network_mode: none`.

```
   kali ───exploit/SSH───▶  web01 (imon agent) ───HMAC alerts───▶  console
   172.30.0.20             172.30.0.10                             172.30.0.5

   admin (offline, no network) ── signed baseline via shared volume ──▶ web01
```

### Workflow: proposing, signing and approving a baseline

Because the host never holds the signing key, baselines move through a
review-and-sign workflow (the "detached signature" pattern):

1. On the host, `imon propose` scans the current state and writes an **unsigned
   proposal** (what the host believes its files are).
2. The proposal is carried to the administrator. `imon sign` shows the
   administrator exactly which files and metadata would become trusted —
   computed from the *previous signed baseline*, not from anything the host
   claims — and, on approval, produces a **signed baseline** with the next
   sequence number, chained to the digest of the previous one.
3. The signed baseline is installed atomically on the host; the agent verifies
   its signature, checks the sequence number has not gone backwards, and adopts
   it, reporting the approved changes.

This means a legitimate change (patching, config edits) is a one-line approval,
while an attacker's edit to the baseline fails verification.

### Design choices and rationale

- **Ed25519 detached signatures** over a **canonical JSON** encoding
  ([`canonical.mjs`](../../src/canonical.mjs)): signing a deterministic byte
  string makes verification independent of key order and formatting, and the
  private key never needs to be on the host.
- **A hash chain of versions** (each baseline references the digest of its
  parent) gives an append-only, verifiable history and makes rollback and gaps
  detectable (`imon verify`).
- **inotify** for real-time detection, with a short debounce so a burst of
  writes is evaluated once, plus a periodic full re-scan to catch anything a
  missed event or an excluded-then-included path could hide.
- **auditd** for attribution: the kernel audit subsystem is the only reliable
  way to learn *which process and user* touched a file. The agent installs watch
  rules, tails the audit log, and correlates the change it detected with the
  matching syscall event, resolving uid/gid to names and linking the session to
  its SSH login record for the source IP.
- **Fail-closed and out-of-band alerting**: if the baseline cannot be trusted at
  start-up the agent refuses to run and says why on the command-line channels;
  alerts also go to a separate console that notices when a host goes silent, so
  killing the agent is itself an alert.

---

## III. Proof of concept and tests

### Unit and integration tests

`npm test` runs 32 tests ([`test/`](../../test)) with no root or Docker, on
Node 22 and 24 in CI:

- **Signing and tamper rejection** ([`baseline.test.mjs`](../../test/baseline.test.mjs)):
  a signed baseline verifies; any edit (a hash, an added/removed entry, the
  policy, the sequence number, a mode bit) breaks the signature; a baseline
  signed by a different key is rejected; the version chain is validated and a
  removed version is detected as a gap; private keys are written `0600` and can
  be passphrase-encrypted.
- **Detection and classification** ([`detection.test.mjs`](../../test/detection.test.mjs)):
  content vs. metadata vs. type changes are told apart; a content change with a
  rewound timestamp is flagged as timestomping; setuid/setgid, world-writable
  and critical-path changes escalate severity with the right ATT&CK tags; the
  scanner records metadata, follows no symlinks and honours exclusions; a
  same-size edit that restores the timestamp is still caught (the v1
  acceptance case, now with metadata).
- **Audit parsing and attribution** ([`audit.test.mjs`](../../test/audit.test.mjs)):
  audit lines (including hex-encoded and enriched fields) are parsed; an event is
  condensed to who/what/which-paths; a change is linked to the login user,
  effective user, SSH source, process and command; the log follower picks up
  appended lines.
- **Alerting** ([`alerts.test.mjs`](../../test/alerts.test.mjs)): the JSONL alert
  log is hash-chained and detects edits, deletions and reordering; webhook
  alerts carry a verifiable HMAC; deliveries are queued and retried while the
  receiver is down; severity filtering works and heartbeats always pass.
- **The agent end to end** ([`agent.test.mjs`](../../test/agent.test.mjs)):
  real-time detection and classification; detecting and then accepting a signed
  update; rejecting a tampered baseline, a rollback, and a swapped trust anchor;
  refusing to start on a rolled-back or foreign baseline.

### End-to-end attacks in the testbed

`./testbed.sh up && ./testbed.sh attack` runs the four scenarios against the live agent;
[`test/testbed-assert.mjs`](../../test/testbed-assert.mjs) then checks the console
received every expected detection. Result of a full run:

```
PASS  web shell detected under /var/www/html
PASS  web shell attributed to the web-app user
PASS  root authorized_keys change is critical
PASS  SSH-key change attributed to deploy from the attacker IP
PASS  sudoers backdoor detected (privilege escalation)
PASS  cron persistence detected
PASS  ld.so.preload hijack detected
PASS  timestomping detected on /etc/profile
PASS  setuid on a system binary is critical
PASS  baseline tampering rejected
PASS  baseline rollback rejected
PASS  trust-anchor removal detected
PASS  console raised a dead-man alert after the agent was killed

13 alerts received: 8 critical, 3 high, 0 medium.
All detections fired as expected.
```

The whole testbed run — build, start, sign the baseline, attack, assert, verify — also
runs in GitHub Actions on every push ([`.github/workflows/ci.yml`](../../.github/workflows/ci.yml)),
so a regression that breaks a detection fails the build.

### Attribution in action

The core of requirement 4: when the attacker appends a key to root's
`authorized_keys` over SSH, the agent does not just report *that* the file
changed — it reports **who**:

> `/root/.ssh/authorized_keys: content modified` — **CRITICAL**\
> who: **deploy → root**  ·  from: **172.30.0.20 · session 26**\
> process: `/usr/bin/dash · pid 15275 · openat`\
> why: root SSH authorized keys (persistence)  ·  detected: real time (inotify)

![Attribution of a change to a user over SSH](images/alert-attribution.jpg)

The login user (`deploy`), the effective user (`root`, via sudo), the SSH source
address, the process and the command are all recovered from the audit log and
correlated with the file change.

### The console after an attack

![The console after an attack run](images/console-overview.jpg)

The dashboard shows the host card (baseline sequence, signing key, attribution
status, state), severity counts, and the alert feed. The host is marked
**SILENT** because the attacker killed the agent — a critical alert the console
raised on its own.

### Verifying the evidence

After the attack run, `./testbed.sh verify` checks both pieces of evidence:

```
$ ./testbed.sh verify
Baseline signature chain (from the admin's key):
seq    1  fb851e62a649a78a  2026-12-17T13:44:58.314Z  initial baseline
seq    1  fb851e62a649a78a  2026-12-17T13:44:58.314Z  initial baseline
PROBLEM: gap: seq 1 is followed by seq 1
PROBLEM: seq 1 does not point at the digest of seq 1

Agent-side alert log (hash chain):
Alert log intact: 12 record(s), head 605293d69f52ee3c
```

The two `PROBLEM` lines are the rollback attack showing up in the version
history: the attacker replaced the current baseline (seq 2) with the archived
seq 1, so the chain now goes from seq 1 back to seq 1. Every individual file is
still validly signed, which is exactly why a signature check alone would not
catch a rollback and the sequence chain is needed. The alert log is intact; if
any of its past records had been edited or deleted, `verify-log` would report
the first broken link (the unit tests cover edits, deletions and reordering).

---

## IV. Difficulties faced and skills acquired

- **Deciding what "trusted" means.** The hardest part was not code but the
  threat model: if the attacker has root, the on-disk baseline is attacker-controlled, so
  integrity has to rest on a key the host never holds. This drove
  the whole proposal/sign/verify design and the move from v1's plain JSON file to
  a signed, chained document.
- **Building the baseline in the wrong place.** In our first testbed run the
  admin station scanned *its own* filesystem to create the baseline, so the
  agent started with 117 false differences. The fix was to produce the proposal
  on the monitored host and only *sign* it on the admin station, which is also
  the correct trust design: the host describes its state, the admin decides
  whether to trust it.
- **Running auditd inside a container.** The kernel audit interface only works
  from the host's initial PID namespace, so the target container needs
  `privileged` and `pid: host`, and auditing has to be switched on
  (`auditctl -e 1`). We accept that only in the testbed and note it as such.
- **Correlating audit records with file changes.** An audit event arrives as
  several lines (SYSCALL, CWD, PATH, PROCTITLE), slightly *after* the inotify
  event, with relative paths and hex-encoded fields. Matching failed at first
  because some PATH records end with a trailing slash; normalising paths and a
  short wait-and-retry fixed it. Linking the session id to the SSH login record
  gives the source IP.
- **Testing the tamper detection realistically.** A rollback can only be shown
  if an older signed version exists, so the testbed builds a short history
  (seq 1, then seq 2) before the attack. We also learned that stopping the agent
  normally lets it report its own shutdown, so the console's dead-man switch only
  matters for a hard kill; the scenario therefore uses `kill -9`.
- **Docker Desktop on macOS.** Our project folder was not shared with Docker
  Desktop, so bind mounts failed. We switched the testbed to build contexts and
  named volumes, which also makes it portable to Linux and CI.
- **Scripting the attacker.** Escalating with `sudo` over SSH needs the password
  on standard input, and commands passed through two shells broke on quoting;
  sending each payload base64-encoded solved both.

**Skills acquired:** digital signatures and key management (Ed25519, detached
signatures, hash chains); the Linux audit subsystem (`auditctl`, audit log
format, syscall/PATH correlation); inotify and real-time filesystem monitoring;
designing from an explicit threat model; multi-container testbed design with Docker
Compose; and continuous testing of security detections in CI.

---

## V. Conclusion

We extended a basic directory hasher into a file integrity monitor with all five
capabilities the TA's feedback asked for, and we validated each of them with
live attacks in an isolated testbed, designed against an explicit threat model
with a clear trust boundary.

The central idea is that **integrity cannot rest on the host that is being
attacked**. By keeping the signing key off the host, chaining signed baselines,
attributing changes through the kernel's audit subsystem, and sending alerts to
an out-of-band console with a dead-man switch, the system remains useful even
against an attacker who reaches root: they cannot forge the baseline, cannot
roll it back, cannot remove the trust anchor, and cannot even kill the monitor
without raising a critical alert.

What it is not: a production EDR. Attribution needs auditd and root (Linux
only); while the agent runs it trusts the host kernel; a very high change rate
can outpace per-event audit correlation; and the console authenticates agents by
a shared HMAC secret rather than mutual TLS. Each has a clear production path —
a signed-package update channel for the agent, mTLS between agent and console,
and eBPF (Falco/Tetragon) as a lower-level attribution source — which we note as
future work rather than claim as done.

For periodic and real-time integrity checking of a defined set of sensitive
files on a Linux host, with trustworthy evidence and clear attribution, the
proof of concept does what it set out to do.

---

### Appendix — running it

| Command | What it does |
|---|---|
| `npm test` | 32 unit/integration tests |
| `cd testbed && ./testbed.sh up` | build the testbed, start it, create & sign the first baseline |
| `./testbed.sh attack` | run the four attack scenarios |
| `./testbed.sh verify` | verify the signature chain and the alert-log hash chain |
| `node test/testbed-assert.mjs` | assert every expected detection fired |
| `./testbed.sh down` | tear the testbed down |

Full command reference: `node bin/imon.mjs --help`.
