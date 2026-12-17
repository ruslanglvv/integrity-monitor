import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { test } from 'node:test';
import { Dispatcher, JsonlSink, WebhookSink, verifyAlertLog } from '../src/alerts/sinks.mjs';
import { makeAlert } from '../src/alerts/alert.mjs';
import { waitFor, workspace } from './helpers.mjs';

const alert = (severity, title) => makeAlert({ type: 'FILE_CHANGE', severity, title, context: {} });

test('the alert log is hash-chained and detects edits, deletions and reordering', async (t) => {
  const dir = await workspace(t);
  const path = join(dir, 'alerts.jsonl');
  const sink = new JsonlSink(path);
  await sink.init();
  for (const n of [1, 2, 3]) await sink.send(alert('high', `alert ${n}`));

  // A restarted agent continues the same chain.
  const resumed = new JsonlSink(path);
  await resumed.init();
  await resumed.send(alert('low', 'alert 4'));
  assert.deepEqual(await verifyAlertLog(path).then((r) => [r.ok, r.count]), [true, 4]);

  const lines = (await readFile(path, 'utf8')).trimEnd().split('\n');
  const tampered = lines.map((line) => line.replace('alert 2', 'nothing to see'));
  await writeFile(path, `${tampered.join('\n')}\n`);
  assert.match((await verifyAlertLog(path)).error, /line 2: contents were modified/);

  await writeFile(path, `${[lines[0], lines[2], lines[3]].join('\n')}\n`);
  assert.match((await verifyAlertLog(path)).error, /line 2: link to previous record is broken/);
});

test('webhook alerts carry an HMAC that the receiver can verify', async (t) => {
  const received = [];
  const server = createServer((request, response) => {
    let body = '';
    request.on('data', (chunk) => { body += chunk; });
    request.on('end', () => {
      received.push({ headers: request.headers, body });
      response.end('ok');
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => server.close());

  const sink = new WebhookSink(`http://127.0.0.1:${server.address().port}/`, { secret: 's3cret' });
  await sink.send(alert('critical', 'setuid'));
  await waitFor(() => received.length === 1);
  const { headers, body } = received[0];
  assert.equal(JSON.parse(body).title, 'setuid');
  assert.equal(headers['x-imon-signature'], WebhookSink.sign('s3cret', headers['x-imon-timestamp'], body));
  assert.notEqual(headers['x-imon-signature'], WebhookSink.sign('wrong', headers['x-imon-timestamp'], body));
});

test('webhook deliveries are queued while the receiver is down', async (t) => {
  const received = [];
  const server = createServer((request, response) => {
    let body = '';
    request.on('data', (chunk) => { body += chunk; });
    request.on('end', () => { received.push(JSON.parse(body).title); response.end(); });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  await new Promise((resolve) => server.close(resolve));

  const sink = new WebhookSink(`http://127.0.0.1:${port}/`);
  await sink.send(alert('high', 'first'));
  await sink.send(alert('high', 'second'));
  assert.equal(sink.queue.length, 2);

  await new Promise((resolve) => server.listen(port, '127.0.0.1', resolve));
  t.after(() => server.close());
  await waitFor(() => received.length === 2, { timeoutMs: 8000 });
  assert.deepEqual(received, ['first', 'second']);
});

test('the dispatcher filters by minimum severity but always passes heartbeats', async () => {
  const seen = [];
  const dispatcher = new Dispatcher([{ send: (a) => seen.push(a.severity) }], { minSeverity: 'high' });
  await dispatcher.send(alert('low', 'x'));
  await dispatcher.send(alert('critical', 'y'));
  await dispatcher.send(makeAlert({ type: 'HEARTBEAT', severity: 'info', title: 'hb', context: {} }));
  assert.deepEqual(seen, ['critical', 'info']);
});
