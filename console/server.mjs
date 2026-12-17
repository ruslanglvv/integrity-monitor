// Integrity Console: receives alerts from imon agents, verifies their HMAC,
// watches agent heartbeats, and serves a live dashboard for analysts.
// It is the out-of-band half of the design: an attacker who becomes root on a
// monitored host can stop or fool that host's agent, but cannot erase what was
// already delivered here, and the console notices when the agent goes silent,
// changes its trust anchor, or falls back to an older baseline.
import { createHmac, randomUUID, timingSafeEqual } from 'node:crypto';
import { createServer } from 'node:http';
import { appendFile, mkdir, readFile } from 'node:fs/promises';
import { extname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const PORT = Number(process.env.PORT ?? 8080);
const DATA = process.env.CONSOLE_DATA ?? '/data';
const SECRET = process.env.IMON_WEBHOOK_SECRET ?? '';
const SILENCE_FACTOR = Number(process.env.SILENCE_FACTOR ?? 3);
const MAX_SKEW_MS = 5 * 60 * 1000;
const PUBLIC = fileURLToPath(new URL('./public/', import.meta.url));
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml' };

const events = [];
const seen = new Set();
const agents = new Map();
const clients = new Set();
const log = (message) => process.stdout.write(`[console] ${message}\n`);

function verifySignature(headers, body) {
  if (!SECRET) return true;
  const timestamp = headers['x-imon-timestamp'];
  const signature = headers['x-imon-signature'] ?? '';
  if (!timestamp || Math.abs(Date.now() - Number(timestamp)) > MAX_SKEW_MS) return false;
  const expected = `sha256=${createHmac('sha256', SECRET).update(`${timestamp}.${body}`).digest('hex')}`;
  return signature.length === expected.length && timingSafeEqual(Buffer.from(signature), Buffer.from(expected));
}

function broadcast(kind, payload) {
  const frame = `event: ${kind}\ndata: ${JSON.stringify(payload)}\n\n`;
  for (const client of clients) client.write(frame);
}

async function record(event) {
  events.push(event);
  if (events.length > 5000) events.shift();
  await appendFile(join(DATA, 'events.jsonl'), `${JSON.stringify(event)}\n`).catch(() => {});
  broadcast('alert', event);
}

function consoleAlert(host, type, severity, title, extra = {}) {
  return record({
    id: randomUUID(), time: new Date().toISOString(), host, type, severity, title, source: 'console', ...extra,
  });
}

function agentView(agent) {
  return { ...agent, secondsSinceSeen: Math.round((Date.now() - agent.lastSeen) / 1000) };
}

function publishAgents() {
  broadcast('agents', [...agents.values()].map(agentView));
}

// Remote checks that do not depend on the (possibly compromised) agent's honesty.
async function trackAgent(event) {
  const ctx = event.agent ?? {};
  const known = agents.get(event.host);
  const agent = known ?? { host: event.host, pinnedKeyId: ctx.keyId, maxSeq: 0, state: 'online', firstSeen: Date.now() };
  agent.lastSeen = Date.now();
  if (event.type === 'HEARTBEAT') agent.intervalSeconds = event.details?.intervalSeconds ?? 15;
  agent.details = event.type === 'HEARTBEAT' ? event.details : agent.details;
  agent.keyId = ctx.keyId ?? agent.keyId;
  agent.attribution = ctx.attribution ?? agent.attribution;
  agents.set(event.host, agent);

  if (agent.state === 'silent') {
    await consoleAlert(event.host, 'AGENT_RECOVERED', 'info', `${event.host}: agent is reporting again after a silence`);
  }
  agent.state = event.type === 'AGENT_STOPPING' ? 'stopped' : 'online';

  const foreignKey = ctx.keyId && agent.pinnedKeyId && ctx.keyId !== agent.pinnedKeyId;
  if (foreignKey) agent.state = 'compromised';
  if (foreignKey && agent.keyAlerted !== ctx.keyId) {
    agent.keyAlerted = ctx.keyId;
    await consoleAlert(event.host, 'TRUST_ANCHOR_CHANGED', 'critical',
      `${event.host}: agent now trusts key ${ctx.keyId}, but this console pinned key ${agent.pinnedKeyId}. Baselines on this host can no longer be trusted.`,
      { tags: ['T1553', 'T1562.001'] });
  }
  if (Number.isInteger(ctx.baselineSeq)) {
    if (ctx.baselineSeq < agent.maxSeq && agent.regressionAlerted !== ctx.baselineSeq) {
      agent.regressionAlerted = ctx.baselineSeq;
      await consoleAlert(event.host, 'BASELINE_REGRESSION', 'critical',
        `${event.host}: agent reports baseline seq ${ctx.baselineSeq}, but seq ${agent.maxSeq} was already in use (rollback).`,
        { tags: ['T1565.001'] });
    }
    agent.maxSeq = Math.max(agent.maxSeq, ctx.baselineSeq);
    agent.baselineSeq = ctx.baselineSeq;
  }
  publishAgents();
}

// Dead man's switch: an agent that stops sending heartbeats without saying
// goodbye was most likely killed.
setInterval(async () => {
  for (const agent of agents.values()) {
    const limit = (agent.intervalSeconds ?? 15) * SILENCE_FACTOR * 1000;
    if (agent.state === 'online' && Date.now() - agent.lastSeen > limit) {
      agent.state = 'silent';
      await consoleAlert(agent.host, 'AGENT_SILENT', 'critical',
        `${agent.host}: no heartbeat for ${Math.round((Date.now() - agent.lastSeen) / 1000)} s. The agent was stopped without notice; file changes on this host are unmonitored.`,
        { tags: ['T1562.001'] });
    }
  }
  publishAgents();
}, 5000).unref();

async function readBody(request, limit = 1 << 20) {
  let body = '';
  for await (const chunk of request) {
    body += chunk;
    if (body.length > limit) throw new Error('payload too large');
  }
  return body;
}

function send(response, status, payload, type = 'application/json') {
  response.writeHead(status, { 'content-type': type, 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' });
  response.end(type === 'application/json' ? JSON.stringify(payload) : payload);
}

const server = createServer(async (request, response) => {
  const url = new URL(request.url, 'http://console');
  try {
    if (request.method === 'POST' && url.pathname === '/api/events') {
      const body = await readBody(request);
      if (!verifySignature(request.headers, body)) {
        log(`rejected unsigned or forged alert from ${request.socket.remoteAddress}`);
        return send(response, 401, { error: 'invalid signature' });
      }
      const event = JSON.parse(body);
      if (!event.id || seen.has(event.id)) return send(response, 200, { duplicate: true });
      seen.add(event.id);
      await trackAgent(event);
      if (event.type !== 'HEARTBEAT') await record({ ...event, source: 'agent', receivedAt: new Date().toISOString() });
      return send(response, 202, { ok: true });
    }
    if (request.method === 'POST' && url.pathname.startsWith('/api/events/') && url.pathname.endsWith('/ack')) {
      const id = url.pathname.split('/')[3];
      const event = events.find((item) => item.id === id);
      if (!event) return send(response, 404, { error: 'not found' });
      event.acknowledged = { by: JSON.parse((await readBody(request)) || '{}').by ?? 'analyst', at: new Date().toISOString() };
      broadcast('ack', { id, acknowledged: event.acknowledged });
      return send(response, 200, event);
    }
    if (url.pathname === '/api/events') return send(response, 200, events);
    if (url.pathname === '/api/agents') return send(response, 200, [...agents.values()].map(agentView));
    if (url.pathname === '/api/stream') {
      response.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-store', connection: 'keep-alive' });
      response.write(`event: snapshot\ndata: ${JSON.stringify({ events, agents: [...agents.values()].map(agentView) })}\n\n`);
      clients.add(response);
      const ping = setInterval(() => response.write(': ping\n\n'), 20_000);
      request.on('close', () => { clearInterval(ping); clients.delete(response); });
      return undefined;
    }
    const file = url.pathname === '/' ? 'index.html' : url.pathname.slice(1);
    if (!/^[\w.-]+$/.test(file)) return send(response, 404, 'not found', 'text/plain');
    const content = await readFile(join(PUBLIC, file)).catch(() => null);
    if (!content) return send(response, 404, 'not found', 'text/plain');
    response.writeHead(200, {
      'content-type': TYPES[extname(file)] ?? 'application/octet-stream',
      'content-security-policy': "default-src 'self'; style-src 'self'; script-src 'self'; connect-src 'self'",
      'x-content-type-options': 'nosniff',
    });
    return response.end(content);
  } catch (error) {
    log(`error: ${error.message}`);
    return send(response, 400, { error: error.message });
  }
});

await mkdir(DATA, { recursive: true });
try {
  for (const line of (await readFile(join(DATA, 'events.jsonl'), 'utf8')).split('\n').filter(Boolean)) {
    const event = JSON.parse(line);
    events.push(event);
    seen.add(event.id);
  }
} catch {
  // first start
}
server.listen(PORT, () => log(`listening on :${PORT}${SECRET ? ' (HMAC required)' : ' (WARNING: no IMON_WEBHOOK_SECRET, alerts are not authenticated)'}`));
