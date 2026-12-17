'use strict';

const state = { events: [], agents: [], filter: 'all', hideAcked: false };
const $ = (id) => document.getElementById(id);
const RANK = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };

const TYPE_LABEL = {
  FILE_CHANGE: 'file change',
  FILE_RESTORED: 'restored',
  BASELINE_TAMPERED: 'baseline tampered',
  BASELINE_ROLLBACK: 'baseline rollback',
  BASELINE_MISSING: 'baseline deleted',
  BASELINE_UPDATED: 'baseline approved',
  BASELINE_REGRESSION: 'baseline regression',
  TRUST_ANCHOR_MODIFIED: 'trust anchor modified',
  TRUST_ANCHOR_CHANGED: 'trust anchor changed',
  AGENT_STARTED: 'agent started',
  AGENT_STOPPING: 'agent stopped',
  AGENT_SILENT: 'agent silent',
  AGENT_RECOVERED: 'agent recovered',
};

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs)) {
    if (key === 'class') node.className = value;
    else node.setAttribute(key, value);
  }
  for (const child of children) if (child !== null && child !== undefined) node.append(child);
  return node;
}

function ago(seconds) {
  if (seconds < 60) return `${seconds}s ago`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
  return `${Math.floor(seconds / 3600)}h ago`;
}

function clock(iso) {
  const date = new Date(iso);
  return date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

function mitreUrl(tag) {
  const match = /^T(\d{4})(?:\.(\d{3}))?$/.exec(tag);
  if (!match) return null;
  return `https://attack.mitre.org/techniques/T${match[1]}/${match[2] ? `${match[2]}/` : ''}`;
}

function renderAgents() {
  const box = $('agents');
  box.replaceChildren();
  if (!state.agents.length) {
    box.append(el('div', { class: 'agent waiting' }, el('strong', {}, 'Waiting for agents'), el('span', {}, 'Hosts appear after their first heartbeat.')));
    return;
  }
  for (const agent of state.agents) {
    const label = { online: 'monitoring', stopped: 'stopped', silent: 'silent', compromised: 'untrusted key' }[agent.state] ?? agent.state;
    box.append(el('div', { class: `agent ${agent.state}` },
      el('div', { class: 'agent-head' }, el('span', { class: 'status' }), el('strong', {}, agent.host), el('span', { class: 'state' }, label)),
      el('dl', {},
        el('dt', {}, 'last heartbeat'), el('dd', {}, ago(agent.secondsSinceSeen)),
        el('dt', {}, 'baseline'), el('dd', {}, agent.baselineSeq ? `seq ${agent.baselineSeq}` : '-'),
        el('dt', {}, 'signing key'), el('dd', { class: 'mono' }, agent.keyId ?? '-'),
        el('dt', {}, 'attribution'), el('dd', {}, agent.attribution ?? '-'),
        el('dt', {}, 'open drift'), el('dd', {}, String(agent.details?.openDrift ?? 0)),
        el('dt', {}, 'watched dirs'), el('dd', {}, String(agent.details?.watchedDirectories ?? '-')),
      )));
  }
}

function actorFacts(actor) {
  const facts = [];
  if (!actor) return facts;
  if (actor.source !== 'auditd' || actor.pid === undefined) {
    facts.push(['who', actor.summary ?? 'unknown']);
    return facts;
  }
  const who = actor.loginUser && actor.loginUser !== actor.effectiveUser
    ? `${actor.loginUser} → ${actor.effectiveUser}`
    : actor.effectiveUser ?? actor.user;
  facts.push(['who', who]);
  if (actor.sourceAddress) facts.push(['from', `${actor.sourceAddress}${actor.session != null ? ` · session ${actor.session}` : ''}`]);
  facts.push(['process', `${actor.exe} · pid ${actor.pid} · ${actor.syscall}`]);
  if (actor.command) facts.push(['command', actor.command]);
  return facts;
}

function diffTable(before, after) {
  if (!before && !after) return null;
  const rows = [
    ['type', (e) => e.type],
    ['mode', (e) => e.mode],
    ['owner', (e) => `${e.owner}:${e.group}`],
    ['size', (e) => (e.size === undefined ? undefined : `${e.size} B`)],
    ['sha256', (e) => (e.sha256 ? `${e.sha256.slice(0, 16)}…` : undefined)],
    ['target', (e) => e.target],
    ['mtime', (e) => (e.mtime ? e.mtime.replace('T', ' ').replace(/\.\d+Z$/, 'Z') : undefined)],
  ];
  const table = el('table', {}, el('thead', {}, el('tr', {}, el('th', {}, ''), el('th', {}, 'baseline'), el('th', {}, 'now'))));
  const body = el('tbody');
  for (const [label, get] of rows) {
    const was = before ? get(before) : undefined;
    const now = after ? get(after) : undefined;
    if (was === undefined && now === undefined) continue;
    const changed = was !== now;
    body.append(el('tr', { class: changed ? 'changed' : '' },
      el('th', {}, label), el('td', {}, was ?? (before ? '' : 'absent')), el('td', {}, now ?? (after ? '' : 'absent'))));
  }
  table.append(body);
  return table;
}

function renderAlert(event) {
  const node = document.getElementById('alert-template').content.firstElementChild.cloneNode(true);
  node.dataset.id = event.id;
  node.classList.add(event.severity);
  if (event.acknowledged) node.classList.add('acked');
  node.querySelector('.sev').textContent = event.severity;
  node.querySelector('.type').textContent = TYPE_LABEL[event.type] ?? event.type;
  node.querySelector('.host').textContent = event.source === 'console' ? `${event.host} · console check` : event.host;
  node.querySelector('time').textContent = clock(event.time);
  node.querySelector('time').dateTime = event.time;
  node.querySelector('.title').textContent = event.title;

  const facts = node.querySelector('.facts');
  const rows = [];
  if (event.path && event.type !== 'FILE_CHANGE') rows.push(['path', event.path]);
  rows.push(...actorFacts(event.actor));
  if (event.reasons?.length) rows.push(['why', event.reasons.join(' · ')]);
  if (event.detection) rows.push(['detected', event.detection === 'realtime' ? 'real time (inotify)' : event.detection]);
  for (const [key, value] of rows) facts.append(el('dt', {}, key), el('dd', {}, value));

  const table = diffTable(event.before, event.after);
  if (table) node.querySelector('.diff').append(table);
  else node.querySelector('.diff').remove();

  const tags = node.querySelector('.tags');
  for (const tag of event.tags ?? []) {
    const url = mitreUrl(tag);
    tags.append(url ? el('a', { href: url, target: '_blank', rel: 'noopener' }, tag) : el('span', {}, tag));
  }
  const ack = node.querySelector('.ack');
  if (event.acknowledged) {
    ack.textContent = `acknowledged ${clock(event.acknowledged.at)}`;
    ack.disabled = true;
  } else {
    ack.addEventListener('click', () => fetch(`/api/events/${event.id}/ack`, {
      method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ by: 'analyst' }),
    }));
  }
  return node;
}

function visible(event) {
  if (state.hideAcked && event.acknowledged) return false;
  if (state.filter === 'all') return true;
  if (state.filter === 'low') return RANK[event.severity] <= 1;
  return event.severity === state.filter;
}

function renderFeed() {
  const feed = $('feed');
  const shown = state.events.filter(visible).slice().reverse();
  feed.replaceChildren(...shown.slice(0, 300).map(renderAlert));
  $('empty').hidden = shown.length > 0;
  const count = (predicate) => state.events.filter(predicate).length;
  $('n-all').textContent = state.events.length;
  for (const severity of ['critical', 'high', 'medium']) $(`n-${severity}`).textContent = count((e) => e.severity === severity);
  $('n-low').textContent = count((e) => RANK[e.severity] <= 1);
  for (const button of document.querySelectorAll('.count')) button.classList.toggle('active', button.dataset.filter === state.filter);
}

function connect() {
  const source = new EventSource('/api/stream');
  source.addEventListener('open', () => { $('live').className = 'live on'; $('live-text').textContent = 'live'; });
  source.addEventListener('error', () => { $('live').className = 'live off'; $('live-text').textContent = 'reconnecting'; });
  source.addEventListener('snapshot', (message) => {
    const data = JSON.parse(message.data);
    state.events = data.events;
    state.agents = data.agents;
    renderAgents();
    renderFeed();
  });
  source.addEventListener('alert', (message) => {
    const event = JSON.parse(message.data);
    state.events.push(event);
    renderFeed();
    const node = document.querySelector(`[data-id="${event.id}"]`);
    node?.classList.add('fresh');
  });
  source.addEventListener('agents', (message) => {
    state.agents = JSON.parse(message.data);
    renderAgents();
  });
  source.addEventListener('ack', (message) => {
    const { id, acknowledged } = JSON.parse(message.data);
    const event = state.events.find((item) => item.id === id);
    if (event) event.acknowledged = acknowledged;
    renderFeed();
  });
}

for (const button of document.querySelectorAll('.count')) {
  button.addEventListener('click', () => { state.filter = button.dataset.filter; renderFeed(); });
}
$('hide-acked').addEventListener('change', (event) => { state.hideAcked = event.target.checked; renderFeed(); });
renderAgents();
connect();
