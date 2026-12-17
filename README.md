# Integrity Monitor

A host-based file integrity monitoring system for Linux: it watches sensitive
files in real time, proves that its own baseline has not been tampered with
using digital signatures, records **what** changed (content **and** metadata),
attributes **who** changed it (user, process and SSH source) through the Linux
audit subsystem, and raises **alerts** to a live console, a tamper-evident log,
a webhook and syslog.

It started as a small course exercise (recursive SHA-256 of a directory against
a JSON baseline) and was extended, following the instructor's feedback, into a
system that addresses the five requested capabilities:

| # | Requested capability | How it is met |
|---|---|---|
| 1 | Real-time monitoring | inotify-based watcher re-checks a touched path within ~0.3 s, plus a periodic full re-scan ([`src/watcher.mjs`](src/watcher.mjs), [`src/agent.mjs`](src/agent.mjs)) |
| 2 | Cryptographic protection of the baseline | Ed25519-signed baselines; the private key never touches the host; rollback and trust-anchor tampering are detected ([`src/baseline.mjs`](src/baseline.mjs), [`src/keys.mjs`](src/keys.mjs)) |
| 3 | File metadata, not just hashes | Tracks type, permissions, owner, group, size, symlink target and mtime; flags setuid/setgid, world-writable and timestomping ([`src/scanner.mjs`](src/scanner.mjs), [`src/diff.mjs`](src/diff.mjs)) |
| 4 | Who (users, processes) changed a file | auditd watch rules + log correlation yield login user, effective user, SSH source IP, process, pid and command ([`src/audit/`](src/audit)) |
| 5 | Security alerting | Severity + MITRE ATT&CK tags; console dashboard, hash-chained JSONL, HMAC webhook, RFC 5424 syslog ([`src/alerts/`](src/alerts), [`console/`](console)) |

**Demo video:** [Google Drive folder](https://drive.google.com/drive/folders/1StQWLA4lZ8T_L5Vu5A5sM8FUSqug8q3X?usp=sharing)

A threat model, design rationale and evaluation are in
[`docs/v2/REPORT.md`](docs/v2/REPORT.md). The original v1 submission is preserved
under [`docs/v1/`](docs/v1).

## Design in one picture

```
  Administrator (offline)                Monitored host (web01)             Analyst
  ┌───────────────────┐                  ┌──────────────────────────┐      ┌──────────────┐
  │ admin.key (Ed25519)│   signed         │  imon agent              │ HMAC │   Integrity   │
  │ imon sign          │── baseline ─────▶│   • inotify watcher      │─────▶│   Console     │
  │ reviews changes    │   (seq n)        │   • metadata diff        │ alert│   dashboard   │
  └───────────────────┘                  │   • auditd attribution   │      │  + dead-man   │
         ▲                                │   • signature check      │      │    switch     │
         │ proposal (unsigned)            └──────────┬───────────────┘      └──────────────┘
         └───────────────────────────────────────────┘
                                   trust boundary: the host never holds the signing key
```

The signing key lives only on the administrator's machine. A monitored host can
produce a *proposal* (a scan of its current state) but cannot sign it. An
attacker who gains root on the host therefore cannot forge an accepted baseline,
silently roll back to an old one, or swap the trust anchor without the agent and
the console raising a critical alert.

## Quick start (without the testbed)

Requires Node.js 22+. On macOS/Windows the monitor runs but attribution is
Linux-only (it needs auditd).

```sh
# 1. Create a signing key (on the admin's machine). Encrypt it in practice:
#    export IMON_KEY_PASSPHRASE=...
node bin/imon.mjs keygen --out ./keys

# 2. Describe what to watch
cat > policy.json <<'JSON'
{ "paths": ["/etc", "/usr/local/bin"],
  "rules": [{ "match": "/etc/ssh/**", "severity": "high", "tags": ["T1098"] }] }
JSON

# 3. Create and sign the first baseline
node bin/imon.mjs propose --policy policy.json --out proposal.json
node bin/imon.mjs sign proposal.json --key keys/admin.key --out baseline.json --yes

# 4. One-off check (exit 0 clean, 1 changed, 2 untrusted baseline)
node bin/imon.mjs check --baseline baseline.json --pubkey keys/admin.pub

# 5. Real-time agent with alerting
sudo node bin/imon.mjs agent --baseline baseline.json --pubkey keys/admin.pub \
     --jsonl /var/log/imon/alerts.jsonl
```

To approve legitimate changes, re-scan and sign a new version (`seq` increments,
the old one is archived for the verifiable chain):

```sh
node bin/imon.mjs approve --baseline baseline.json --key keys/admin.key \
     --path '/etc/ssh/**' --note "rotated host keys" --yes
```

## The attack testbed

An isolated four-container testbed (`testbed/`) demonstrates the whole system against a
realistic intrusion: a vulnerable web app, SSH persistence, a cron/preload
rootkit stub, timestomping, and attempts to disable the monitor itself.

```sh
cd testbed
./testbed.sh up        # build, start, create and sign the first baseline
./testbed.sh attack    # run the four attack scenarios from the attacker container
open http://localhost:8080   # watch the alerts arrive live
./testbed.sh verify    # check the signature chain and the alert-log hash chain
./testbed.sh down      # tear everything down
```

`node test/testbed-assert.mjs` asserts that every expected detection fired with the
right severity and attribution; this runs in CI on every push.

![The console after an attack run](docs/v2/images/console-overview.jpg)

Each file-change alert names the responsible user, SSH source and process:

![A change attributed to a user over SSH](docs/v2/images/alert-attribution.jpg)

## Tests

```sh
npm test                 # 32 unit/integration tests (no root, no Docker needed)
```

The suite covers canonicalisation, signing and tamper rejection, the metadata
diff and severity rules, the audit-log parser and attribution, the alert
channels and hash chain, and the agent's real-time behaviour end to end with a
stub alert sink. The Linux-only attribution path is exercised by `test/audit.test.mjs`
(parsing/correlation) and, in full, by the testbed job in CI.

## Repository layout

```
bin/imon.mjs          CLI entry point
src/
  canonical.mjs       deterministic JSON + SHA-256 (stable signing input)
  keys.mjs            Ed25519 key generation, loading, sign/verify
  baseline.mjs        signed baseline: build, verify, install, version chain
  policy.mjs          what to watch, exclusions, severity rules, glob matcher
  scanner.mjs         filesystem walk recording content + metadata
  diff.mjs            change detection + severity/ATT&CK classification
  watcher.mjs         inotify real-time watcher
  names.mjs           uid/gid -> name resolution
  audit/              auditd rules, log tail, parser, attribution engine
  alerts/             alert model and sinks (console, jsonl, webhook, syslog)
  agent.mjs           the long-running monitor tying it together
  cli.mjs             command parsing and the admin/monitor commands
console/              alert console: webhook receiver + live dashboard
testbed/                  Docker attack testbed (target, attacker, console, admin)
test/                 unit/integration tests + testbed assertions
docs/v2/REPORT.md     report: threat model, design, evaluation
docs/v1/              the original submission (kept for comparison)
```

## Scope and limits

This is a course proof of concept, not a production EDR. Known limits, discussed
in the report: attribution needs root and auditd (Linux only); the agent holds
its verified baseline in memory, so it is as trustworthy as the host's kernel
while running; a very high rate of changes can outpace per-event audit
correlation; and the console authenticates agents by a shared HMAC secret rather
than mutual TLS. Each limit has a noted mitigation or production path.
