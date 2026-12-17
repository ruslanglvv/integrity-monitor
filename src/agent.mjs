import { watch } from 'node:fs';
import { readFile, writeFile } from 'node:fs/promises';
import { basename, dirname, join } from 'node:path';
import { canonicalize, sha256 } from './canonical.mjs';
import { keyIdOf, loadPublicKey } from './keys.mjs';
import { BaselineError, entriesMap, loadVerifiedBaseline, verifyBaseline } from './baseline.mjs';
import { compilePolicy, isUnder } from './policy.mjs';
import { scanPaths, statEntry } from './scanner.mjs';
import { classify, diffEntry, diffMaps } from './diff.mjs';
import { TreeWatcher } from './watcher.mjs';
import { NameResolver } from './names.mjs';
import { AuditAttribution } from './audit/attribution.mjs';
import { fileChangeAlert, makeAlert } from './alerts/alert.mjs';
import { ConsoleSink, Dispatcher, JsonlSink, SyslogSink, WebhookSink } from './alerts/sinks.mjs';

const TAMPER_TAGS = ['T1565.001', 'T1562.001'];

// The long-running monitor:
//   1. verifies the signed baseline against the trust anchor (public key)
//   2. watches every monitored path in real time and re-checks touched paths
//   3. attributes each change to a user/process via auditd
//   4. raises alerts on every configured channel
//   5. guards its own baseline and trust anchor against tampering and rollback
export class Agent {
  constructor(options) {
    this.options = {
      statePath: join(dirname(options.baselinePath), 'agent-state.json'),
      audit: true,
      auditLog: '/var/log/audit/audit.log',
      console: true,
      log: (message) => process.stderr.write(`[imon] ${message}\n`),
      ...options,
    };
    this.names = new NameResolver();
    this.current = new Map();
    this.reported = new Map();
    this.pending = new Set();
    this.queue = Promise.resolve();
    this.startedAt = Date.now();
  }

  log(message) {
    this.options.log(message);
  }

  context() {
    return {
      keyId: this.keyId,
      baselineSeq: this.baseline?.seq,
      baselineDigest: this.digest,
      attribution: this.attribution ? 'auditd' : 'none',
    };
  }

  enqueue(task) {
    this.queue = this.queue.then(task).catch((error) => this.log(`error: ${error.stack ?? error.message}`));
    return this.queue;
  }

  async emit(alert) {
    await this.dispatcher.send(alert);
  }

  // Alert channels: from the signed policy, plus any given on the command line.
  async buildDispatcher(policyAlerts = {}) {
    const o = this.options;
    const sinks = [];
    if (o.console) sinks.push(new ConsoleSink());
    sinks.push(...(o.extraSinks ?? []));
    const jsonl = o.jsonl ?? policyAlerts.jsonl;
    if (jsonl) {
      const sink = new JsonlSink(jsonl);
      await sink.init();
      sinks.push(sink);
    }
    const webhook = o.webhook ?? policyAlerts.webhook;
    if (webhook) sinks.push(new WebhookSink(webhook, { secret: o.webhookSecret, log: (m) => this.log(m) }));
    const syslog = o.syslog ?? policyAlerts.syslog;
    if (syslog) sinks.push(new SyslogSink(syslog));
    return new Dispatcher(sinks, { minSeverity: policyAlerts.minSeverity ?? 'info', log: (m) => this.log(m) });
  }

  async readState() {
    try {
      return JSON.parse(await readFile(this.options.statePath, 'utf8'));
    } catch {
      return null;
    }
  }

  async saveState() {
    const state = { keyId: this.keyId, seq: this.baseline.seq, digest: this.digest, updatedAt: new Date().toISOString() };
    await writeFile(this.options.statePath, JSON.stringify(state, null, 2) + '\n', { mode: 0o600 });
  }

  applyBaseline(doc, digest) {
    this.baseline = doc;
    this.digest = digest;
    this.baseMap = entriesMap(doc);
    this.policy = compilePolicy(doc.policy);
  }

  async start() {
    const { baselinePath, pubkeyPath } = this.options;
    try {
      this.publicKey = await loadPublicKey(pubkeyPath);
      this.keyId = keyIdOf(this.publicKey);
      if (this.options.pinKeyId && this.options.pinKeyId !== this.keyId) {
        throw new BaselineError('key', `Trust anchor key ${this.keyId} does not match the pinned key ${this.options.pinKeyId}.`);
      }
      this.anchorDigest = sha256(await readFile(pubkeyPath));
      const raw = await readFile(baselinePath, 'utf8').catch(() => null);
      const { doc, digest } = await loadVerifiedBaseline(baselinePath, this.publicKey);
      const state = await this.readState();
      if (state && state.keyId === this.keyId && doc.seq < state.seq) {
        throw new BaselineError('rollback', `Baseline seq ${doc.seq} is older than the last accepted seq ${state.seq} (rollback).`);
      }
      this.lastRawDigest = raw ? sha256(raw) : null;
      this.applyBaseline(doc, digest);
      await this.saveState();
    } catch (error) {
      await this.failClosed(error);
      throw error;
    }

    this.dispatcher = await this.buildDispatcher(this.baseline.policy.alerts);
    this.alertsConfig = canonicalize(this.baseline.policy.alerts);

    if (this.options.audit) {
      const reason = AuditAttribution.unavailableReason();
      if (reason) {
        this.auditUnavailable = reason;
        this.log(`attribution disabled: ${reason}`);
      } else {
        this.attribution = new AuditAttribution({ logPath: this.options.auditLog, names: this.names, log: (m) => this.log(m) });
        await this.attribution.start(this.auditPaths());
      }
    }

    await this.emit(makeAlert({
      type: 'AGENT_STARTED',
      severity: 'info',
      title: `Integrity agent started: baseline seq ${this.baseline.seq}, ${this.baseMap.size} objects, key ${this.keyId}`,
      details: { paths: this.policy.paths, attribution: this.attribution ? 'auditd' : this.auditUnavailable ?? 'disabled' },
      context: this.context(),
    }));

    await this.startWatchers();
    this.watchControlFiles();
    await this.enqueue(() => this.fullScan('startup'));
    this.rescanTimer = setInterval(() => this.enqueue(() => this.fullScan('rescan')), this.policy.rescanSeconds * 1000);
    this.heartbeatTimer = setInterval(() => this.heartbeat(), this.policy.alerts.heartbeatSeconds * 1000);
    this.heartbeat();
    this.log(`watching ${this.watcher.size} directories under ${this.policy.paths.join(', ')}`);
  }

  // If the baseline cannot be trusted at start-up, say so loudly on the
  // command-line channels (the policy's own channels are not trustworthy).
  async failClosed(error) {
    const types = { rollback: 'BASELINE_ROLLBACK', missing: 'BASELINE_MISSING', key: 'TRUST_ANCHOR_MODIFIED' };
    const dispatcher = await this.buildDispatcher({});
    await dispatcher.send(makeAlert({
      type: types[error.code] ?? 'BASELINE_TAMPERED',
      severity: 'critical',
      title: `Agent refused to start: ${error.message}`,
      tags: TAMPER_TAGS,
      context: { keyId: this.keyId },
    }));
  }

  auditPaths() {
    const control = [dirname(this.options.baselinePath), dirname(this.options.pubkeyPath)];
    return [...new Set([...this.policy.paths, ...control])];
  }

  async startWatchers() {
    this.watcher?.close();
    this.watcher = new TreeWatcher(this.policy.paths, { isExcluded: this.policy.isExcluded, inScope: this.policy.inScope });
    this.watcher.on('change', (path) => this.schedule(path));
    this.watcher.on('warning', (message) => this.log(message));
    await this.watcher.start();
  }

  // Collects paths for a short window, then re-checks them all at once.
  schedule(path) {
    this.pending.add(path);
    this.firstEventAt ??= Date.now();
    if (this.flushTimer) return;
    this.flushTimer = setTimeout(() => {
      this.flushTimer = null;
      this.enqueue(() => this.flush());
    }, this.policy.debounceMs);
  }

  async flush() {
    const detectedAt = Date.now();
    const scopes = [...this.pending].sort();
    this.pending.clear();
    this.firstEventAt = null;
    // Drop paths already covered by a pending ancestor directory.
    const reduced = scopes.filter((path) => !scopes.some((other) => other !== path && isUnder(path, other) && this.current.get(other)?.type === 'dir'));
    this.waitedForAudit = false;
    for (const scope of reduced) await this.evaluateScope(scope, detectedAt);
  }

  async evaluateScope(scope, detectedAt) {
    if (!this.policy.inScope(scope) || this.policy.isExcluded(scope)) return;
    let entry;
    try {
      entry = await statEntry(scope);
    } catch (error) {
      this.log(`cannot read ${scope}: ${error.message}`);
      return;
    }
    const fresh = entry?.type === 'dir'
      ? await scanPaths([scope], { isExcluded: this.policy.isExcluded, onError: (p, e) => this.log(`cannot read ${p}: ${e.message}`) })
      : new Map(entry ? [[scope, entry]] : []);

    const candidates = new Set(fresh.keys());
    for (const map of [this.current, this.baseMap, this.reported]) {
      for (const path of map.keys()) if (isUnder(path, scope)) candidates.add(path);
    }
    for (const path of candidates) {
      if (fresh.has(path)) this.current.set(path, fresh.get(path));
      else this.current.delete(path);
    }
    for (const path of [...candidates].sort()) await this.assess(path, 'realtime', { at: detectedAt });
  }

  async fullScan(detection) {
    this.current = await scanPaths(this.policy.paths, {
      isExcluded: this.policy.isExcluded,
      onError: (path, error) => this.log(`cannot read ${path}: ${error.message}`),
    });
    const paths = new Set([...this.baseMap.keys(), ...this.current.keys(), ...this.reported.keys()]);
    for (const path of [...paths].sort()) await this.assess(path, detection);
  }

  async attribute(path, detection, at) {
    if (!this.attribution) return { source: 'none', reason: this.auditUnavailable ?? 'attribution disabled', summary: `unknown (${this.auditUnavailable ?? 'attribution disabled'})` };
    // Only the first lookup of a batch waits for auditd to catch up.
    const waitMs = detection === 'realtime' && !this.waitedForAudit ? 1500 : 0;
    this.waitedForAudit = true;
    const windowMs = detection === 'realtime' ? 30_000 : this.attribution.retentionMs;
    const actor = await this.attribution.lookup(path, at ?? Date.now(), { windowMs, waitMs });
    return actor ?? { source: 'auditd', reason: 'no matching audit record', summary: 'unknown (no matching audit record)' };
  }

  async assess(path, detection, { at, quiet = false } = {}) {
    const before = this.baseMap.get(path) ?? null;
    const after = this.current.get(path) ?? null;
    const changes = diffEntry(before, after);
    const previous = this.reported.get(path);

    if (changes.length === 0) {
      if (previous === undefined) return;
      this.reported.delete(path);
      if (quiet) return;
      await this.emit(makeAlert({
        type: 'FILE_RESTORED',
        severity: 'info',
        title: `${path}: back to its baseline state`,
        path,
        detection,
        context: this.context(),
      }));
      return;
    }

    const fingerprint = after ? sha256(canonicalize(after)) : 'deleted';
    if (previous === fingerprint) return;
    this.reported.set(path, fingerprint);

    const classification = classify({ path, before, after, changes }, this.policy);
    const actor = await this.attribute(path, detection, at);
    await this.emit(fileChangeAlert({
      path, before, after, changes, classification, actor, detection, names: this.names, context: this.context(),
    }));
  }

  watchControlFiles() {
    const files = new Set([basename(this.options.baselinePath), basename(this.options.pubkeyPath)]);
    const directories = new Set([dirname(this.options.baselinePath), dirname(this.options.pubkeyPath)]);
    this.controlWatchers = [...directories].map((directory) => watch(directory, (event, name) => {
      if (!name || !files.has(name.toString())) return;
      clearTimeout(this.controlTimer);
      this.controlTimer = setTimeout(() => this.enqueue(() => this.checkControlFiles()), 150);
    }));
  }

  async checkControlFiles() {
    const { baselinePath, pubkeyPath } = this.options;

    const anchor = await readFile(pubkeyPath).then(sha256, () => 'missing');
    if (anchor !== this.anchorDigest && anchor !== this.anchorReported) {
      this.anchorReported = anchor;
      await this.emit(makeAlert({
        type: 'TRUST_ANCHOR_MODIFIED',
        severity: 'critical',
        title: `Trust anchor ${pubkeyPath} was ${anchor === 'missing' ? 'deleted' : 'replaced'}; still trusting key ${this.keyId} loaded at start-up`,
        path: pubkeyPath,
        tags: TAMPER_TAGS,
        actor: await this.attribute(pubkeyPath, 'realtime', Date.now()),
        context: this.context(),
      }));
    }

    let raw;
    try {
      raw = await readFile(baselinePath, 'utf8');
    } catch {
      if (!this.missingReported) {
        this.missingReported = true;
        await this.emit(makeAlert({
          type: 'BASELINE_MISSING',
          severity: 'critical',
          title: `Baseline ${baselinePath} was deleted; continuing with the verified copy in memory (seq ${this.baseline.seq})`,
          path: baselinePath,
          tags: TAMPER_TAGS,
          actor: await this.attribute(baselinePath, 'realtime', Date.now()),
          context: this.context(),
        }));
      }
      return;
    }
    this.missingReported = false;
    const rawDigest = sha256(raw);
    if (rawDigest === this.lastRawDigest) return;
    this.lastRawDigest = rawDigest;

    let verified;
    try {
      verified = verifyBaseline(JSON.parse(raw), this.publicKey);
    } catch (error) {
      await this.emit(makeAlert({
        type: 'BASELINE_TAMPERED',
        severity: 'critical',
        title: `Baseline rejected: ${error.message} Continuing with verified seq ${this.baseline.seq}.`,
        path: baselinePath,
        tags: TAMPER_TAGS,
        actor: await this.attribute(baselinePath, 'realtime', Date.now()),
        context: this.context(),
      }));
      return;
    }
    if (verified.digest === this.digest) return;
    if (verified.doc.seq <= this.baseline.seq) {
      await this.emit(makeAlert({
        type: 'BASELINE_ROLLBACK',
        severity: 'critical',
        title: `Rollback rejected: validly signed but old baseline (seq ${verified.doc.seq}) replaced the current one (seq ${this.baseline.seq})`,
        path: baselinePath,
        tags: TAMPER_TAGS,
        actor: await this.attribute(baselinePath, 'realtime', Date.now()),
        context: this.context(),
      }));
      return;
    }

    const previousMap = this.baseMap;
    const previousRoots = this.policy.paths.join('\n');
    const chainGap = verified.doc.parent !== this.digest;
    this.applyBaseline(verified.doc, verified.digest);
    await this.saveState();
    const approved = diffMaps(previousMap, this.baseMap);

    const alertsConfig = canonicalize(this.baseline.policy.alerts);
    if (alertsConfig !== this.alertsConfig) {
      this.dispatcher.close();
      this.dispatcher = await this.buildDispatcher(this.baseline.policy.alerts);
      this.alertsConfig = alertsConfig;
    }

    await this.emit(makeAlert({
      type: 'BASELINE_UPDATED',
      severity: chainGap ? 'medium' : 'info',
      title: `Signed baseline seq ${verified.doc.seq} accepted: ${approved.length} approved change(s)${verified.doc.note ? ` - "${verified.doc.note}"` : ''}`,
      details: {
        approvedBy: verified.doc.approvedBy,
        approvedPaths: approved.slice(0, 50).map((change) => change.path),
        chainGap,
      },
      context: this.context(),
    }));

    if (this.policy.paths.join('\n') !== previousRoots) {
      await this.startWatchers();
      this.attribution?.installRules(this.auditPaths());
      clearInterval(this.rescanTimer);
      this.rescanTimer = setInterval(() => this.enqueue(() => this.fullScan('rescan')), this.policy.rescanSeconds * 1000);
      await this.fullScan('baseline-update');
      return;
    }
    const paths = new Set([...this.baseMap.keys(), ...this.current.keys(), ...this.reported.keys()]);
    for (const path of [...paths].sort()) await this.assess(path, 'baseline-update', { quiet: true });
  }

  heartbeat() {
    this.dispatcher.send(makeAlert({
      type: 'HEARTBEAT',
      severity: 'info',
      title: 'heartbeat',
      details: {
        uptimeSeconds: Math.round((Date.now() - this.startedAt) / 1000),
        objects: this.current.size,
        watchedDirectories: this.watcher?.size ?? 0,
        openDrift: this.reported.size,
        intervalSeconds: this.policy.alerts.heartbeatSeconds,
      },
      context: this.context(),
    }));
  }

  async stop(signal = 'stop') {
    clearInterval(this.rescanTimer);
    clearInterval(this.heartbeatTimer);
    clearTimeout(this.flushTimer);
    clearTimeout(this.controlTimer);
    this.watcher?.close();
    for (const watcher of this.controlWatchers ?? []) watcher.close();
    this.attribution?.stop();
    await this.queue;
    await this.emit(makeAlert({
      type: 'AGENT_STOPPING',
      severity: 'high',
      title: `Integrity agent stopping (${signal}); files are no longer monitored on this host`,
      tags: ['T1562.001'],
      context: this.context(),
    }));
    this.dispatcher.close();
  }
}
