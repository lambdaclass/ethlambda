// Adapted from gattaca-com/silver, MIT, see LICENSE-silver.
// Gossip pane, flow view: a sankey of the last minute's gossip messages.
// Received ones split into those already known and new ones; new ones into
// accepted, rejected and the rest; accepted ones are relayed. Copies gossipsub
// drops by itself never reach a counter, so they are not in here.

import { TOPICS, topicName } from './gossip_traffic.js';
import { escape, fmtCount, tabs } from './view.js';

const WINDOW_S = 60;
const ALL = 'all';
/** Ignored for repeating what the node has: the message, or every vote in it. */
const KNOWN = new Set(['already_seen', 'already_stored', 'covered_bits']);

const COLS = 4;
const W = 760;
const H = 360;
const NODE_W = 12;
const GAP = 16;
/** Right of the last column, for its labels. */
const LABEL_W = 280;
const MIN_NODE_H = 2;

function totals(state, topic, w) {
  const g = { received: state.growth(`msgs:${topic}`, w), known: 0, accepted: 0, rejected: 0 };
  for (const key of state.keys(`verdict:${topic}:`)) {
    const [, , outcome, reason] = key.split(':');
    const grown = state.growth(key, w);
    if (outcome === 'accept') g.accepted += grown;
    else if (outcome === 'reject') g.rejected += grown;
    else if (KNOWN.has(reason)) g.known += grown;
  }
  return g;
}

/** Validation lags reception, so within a window verdicts can outnumber
 *  arrivals: new messages are then as many as their verdicts. */
function graph(g) {
  const fresh = Math.max(g.received - g.known, g.accepted + g.rejected);
  const nodes = [
    { id: 'received', col: 0, label: 'received', colour: 'var(--muted)' },
    { id: 'new', col: 1, label: 'new', colour: 'var(--muted)' },
    { id: 'known', col: 1, label: 'nothing new', colour: 'var(--idle)' },
    { id: 'accepted', col: 2, label: 'accepted', colour: 'var(--ok)' },
    { id: 'pending', col: 2, label: 'ignored / validating', colour: 'var(--c-warn)' },
    { id: 'rejected', col: 2, label: 'rejected', colour: 'var(--bad)' },
    { id: 'relayed', col: 3, label: 'relayed', colour: 'var(--fill)' },
  ];
  const links = [
    { from: 'received', to: 'new', value: fresh },
    { from: 'received', to: 'known', value: g.known },
    { from: 'new', to: 'accepted', value: g.accepted },
    { from: 'new', to: 'pending', value: fresh - g.accepted - g.rejected },
    { from: 'new', to: 'rejected', value: g.rejected },
    { from: 'accepted', to: 'relayed', value: g.accepted },
  ].filter((l) => l.value > 0);
  return { nodes, links };
}

/** Positions nodes column by column, stacked in list order, on one scale
 *  fitted to the fullest column; then stacks each node's bands in link
 *  order. Empty nodes are dropped. */
function layout({ nodes, links }) {
  const byId = new Map(nodes.map((n) => [n.id, { ...n, in: 0, out: 0 }]));
  for (const l of links) {
    byId.get(l.from).out += l.value;
    byId.get(l.to).in += l.value;
  }
  const shown = [...byId.values()].filter((n) => Math.max(n.in, n.out) > 0);
  for (const n of shown) n.value = Math.max(n.in, n.out);
  const cols = Array.from({ length: COLS }, (_, c) => shown.filter((n) => n.col === c));
  const scale = Math.min(
    ...cols.filter((c) => c.length).map((c) => (H - GAP * (c.length - 1)) / c.reduce((t, n) => t + n.value, 0)),
  );
  cols.forEach((col, c) => {
    let y = 0;
    for (const n of col) {
      n.x = (c * (W - NODE_W)) / (COLS - 1);
      n.y = y;
      n.h = Math.max(n.value * scale, MIN_NODE_H);
      n.outY = n.y;
      n.inY = n.y;
      y += n.h + GAP;
    }
  });
  const bands = links.map((l) => {
    const from = byId.get(l.from);
    const to = byId.get(l.to);
    const h = l.value * scale;
    const band = { ...l, colour: to.colour, h, x0: from.x + NODE_W, y0: from.outY, x1: to.x, y1: to.inY };
    from.outY += h;
    to.inY += h;
    return band;
  });
  return { nodes: shown, bands };
}

function bandPath({ x0, y0, x1, y1, h }) {
  const mx = (x0 + x1) / 2;
  return `M${x0},${y0} C${mx},${y0} ${mx},${y1} ${x1},${y1} L${x1},${y1 + h} C${mx},${y1 + h} ${mx},${y0 + h} ${x0},${y0 + h} Z`;
}

function sankey(g, secs) {
  const { nodes, bands } = layout(graph(g));
  const rate = (v) => (secs > 0 ? `${(v / secs).toFixed(1)}/s` : '');
  const nodeLabel = (n) => `${n.label} ${fmtCount(n.value)}`;
  const paths = bands
    .map((b) => `<path class="band" d="${bandPath(b)}" style="fill:${b.colour}"><title>${escape(`${b.from} → ${b.to}: ${fmtCount(b.value)} (${rate(b.value)})`)}</title></path>`)
    .join('');
  const boxes = nodes
    .map((n) => {
      const ty = n.y + n.h / 2;
      return `<g><title>${escape(`${n.label}: ${fmtCount(n.value)} (${rate(n.value)})`)}</title>
        <rect x="${n.x}" y="${n.y}" width="${NODE_W}" height="${n.h}" style="fill:${n.colour}"/>
        <text x="${n.x + NODE_W + 6}" y="${ty}" dy="0.35em">${escape(nodeLabel(n))}</text></g>`;
    })
    .join('');
  return `<svg viewBox="0 -8 ${W + LABEL_W} ${H + 16}" role="img" aria-label="gossip message flow">${paths}${boxes}</svg>`;
}

export function render(state, ui) {
  const w = state.window(WINDOW_S);
  if (!w) return '<p class="empty">no samples yet</p>';
  const byTopic = new Map(TOPICS.map((t) => [t, totals(state, t, w)]).filter(([, g]) => g.received + g.accepted > 0));
  const all = { received: 0, known: 0, accepted: 0, rejected: 0 };
  for (const g of byTopic.values()) for (const k of Object.keys(all)) all[k] += g[k];
  const topic = byTopic.has(ui.flowTopic) ? ui.flowTopic : ALL;
  const names = [[ALL, ALL], ...[...byTopic.keys()].map((t) => [t, topicName(t)])];
  const g = byTopic.get(topic) ?? all;
  const body = g.received ? sankey(g, w.secs) : '<p class="empty">no gossip in the window</p>';
  return `${tabs(names, topic, 'data-flow-topic')}
    <p class="meta">messages over the last ${Math.round(w.secs)} s; “nothing new” repeats a message, or only votes, the node already has</p>
    <div class="gossip-flow">${body}</div>`;
}

export function click(target, ui) {
  const topic = target.closest('[data-flow-topic]')?.dataset.flowTopic;
  if (topic) ui.flowTopic = topic;
}
