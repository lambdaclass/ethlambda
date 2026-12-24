// Data flow pane: the node's parts, and the messages between them. One line
// per direction between two tiles, as wide and bright as its traffic; one spot
// on it per kind of message, coloured by how long the receiver takes.
// Adapted from gattaca-com/silver, MIT, see LICENSE-silver.

import {
  Layout, chartSlot, colourRamp, detailPanel, drawTrunks, handlerStep, rateWidth, spotRadius, svg, widthSwatch,
} from './flow_layout.js';
import * as silver from './flow_silver.js';
import { TOPICS } from './gossip_traffic.js';
import { colour, escape, fmtBytesRate, fmtMs, fmtRate } from './view.js';

/** A hexagon: every straight tile-to-tile line clears every other box. */
const TILES = {
  network: { label: 'Network', x: 75, y: 230, about: 'The p2p task: gossipsub and request/response.' },
  checks: { label: 'Checks', x: 240, y: 40, about: 'Gossip validation, on a thread pool.' },
  chain: { label: 'Chain', x: 520, y: 40, about: 'The chain actor: imports blocks, one at a time.' },
  execution: { label: 'Execution', x: 240, y: 420, about: 'The execution client, over the Engine API.' },
  storage: { label: 'Storage', x: 520, y: 420, about: 'Blocks, columns and states on disk.' },
  forkchoice: { label: 'Fork choice', x: 685, y: 230, about: 'Votes and head selection, run by the chain actor.' },
};
/** By `data-flow` of each diagram. */
const LAYOUTS = { own: new Layout('ethlambda-live.tile-layout.v1', TILES), silver: silver.LAYOUT };

const NAMES = {
  beacon_block: 'blocks', beacon_aggregate_and_proof: 'aggregates', beacon_attestation: 'attestations',
  data_column_sidecar: 'data columns', sync_committee_contribution_and_proof: 'sync contributions',
  payload_attestation_message: 'payload votes', execution_payload: 'payloads', execution_payload_bid: 'payload bids',
  proposer_preferences: 'proposer preferences', voluntary_exit: 'exits', proposer_slashing: 'slashings', bls_to_execution_change: 'credential changes',
};

/** `count`: the counters that grow by one per message. `wait` and `work`:
 *  `[name, label]` of the timers for its queue and its handler, where the node
 *  has them. */
const QUEUES = [
  ...TOPICS.map((t) => ({ from: 'network', to: 'checks', name: NAMES[t], count: [`wait_n:${t}`], wait: ['wait', t], work: ['run', t] })),
  ...TOPICS.map((t) => ({ from: 'checks', to: 'network', name: `relay ${NAMES[t]}`, count: [`verdict:${t}:accept:valid`] })),
  { from: 'checks', to: 'chain', name: 'blocks', count: ['phase_n:cascade'], wait: ['phase', 'queue'], work: ['phase', 'cascade'] },
  { from: 'checks', to: 'chain', name: 'aggregates', count: ['agg_wait_n'], wait: ['agg_wait', ''], work: ['agg', ''] },
  { from: 'checks', to: 'chain', name: 'data columns', count: ['verdict:data_column_sidecar:accept:valid'] },
  { from: 'checks', to: 'chain', name: 'payloads', count: ['verdict:execution_payload:accept:valid'] },
  { from: 'checks', to: 'chain', name: 'payload votes', count: ['verdict:payload_attestation_message:accept:valid'] },
  { from: 'chain', to: 'network', name: 'columns built from blobs', count: ['el_cols:published'] },
  { from: 'chain', to: 'execution', name: 'newPayload', count: ['payload_n'], work: ['payload', ''] },
  { from: 'chain', to: 'execution', name: 'forkchoiceUpdated', count: ['phase_n:fcu'], work: ['phase', 'fcu'] },
  { from: 'chain', to: 'execution', name: 'getBlobs', count: ['blobs_n'], work: ['blobs', ''] },
  { from: 'chain', to: 'storage', name: 'blocks', count: ['phase_n:store'], work: ['phase', 'store'] },
  { from: 'chain', to: 'storage', name: 'data columns', count: ['cols_n'] },
  { from: 'chain', to: 'storage', name: 'states', count: ['write_n'], wait: ['phase', 'writer_wait'], work: ['write', ''] },
  { from: 'chain', to: 'forkchoice', name: 'votes in blocks', count: ['phase_n:block_atts'], work: ['phase', 'block_atts'] },
  { from: 'chain', to: 'forkchoice', name: 'head selection', count: ['head_n'], work: ['head', ''] },
  { from: 'chain', to: 'forkchoice', name: 'fast confirmation', count: ['fcr_n'], work: ['fcr', ''] },
].map((q) => ({ ...q, id: `${q.from}>${q.to}:${q.name}` }));

const total = (state, keys) => keys.reduce((sum, key) => sum + (state.rate(key) ?? 0), 0);

function edges(state, ui) {
  const items = QUEUES.filter((q) => q.count.some((key) => state.columns.has(key))).map((q) => {
    const rate = total(state, q.count);
    const [wait, work] = [q.wait, q.work].map((t) => t && state.mean(...t));
    const fill = rate > 0 ? `qf${handlerStep(work)}` : 'qf-idle';
    const title = [`${TILES[q.from].label} → ${TILES[q.to].label}: ${q.name}`, rate ? fmtRate(rate) : 'nothing this second',
      q.wait ? `queue wait ${fmtMs(wait)}` : null, q.work ? `handler ${fmtMs(work)}` : 'not timed'].filter(Boolean).join('\n');
    return {
      fromName: q.from, toName: q.to, rate, counted: true, fill, r: spotRadius(rate > 0 ? rateWidth(rate) : 1.5),
      show: q.id === ui.hover, mark: q.id === ui.selected ? 'selected' : '', pinned: q.id === ui.selected,
      attrs: `data-q="${escape(q.id)}"`, title, label: `${q.name} ${rate ? fmtRate(rate) : 'idle'}`,
    };
  });
  return drawTrunks(TILES, items, rateWidth, ui.trunk);
}

/** Each tile's share of the last second spent working. */
function notes(state) {
  const secs = (...keys) => total(state, keys);
  const note = (busy, title) => ({ busy, line: `busy ${Math.round(busy * 100)}%`, title });
  const checks = secs(...state.keys('run_s:'));
  return {
    network: { line: `${fmtRate(total(state, state.keys('msgs:')))} in` },
    checks: note(checks, 'Seconds of checking per second: over 100% is more than one thread.'),
    chain: note(secs('phase_s:arrival', 'agg_s'), 'Share of the last second spent on blocks and aggregates, waits for the execution client included.'),
    execution: note(secs('payload_s', 'phase_s:fcu', 'blobs_s'), 'Share of the last second with an Engine API call open.'),
    storage: note(secs('write_s'), `Share of the last second spent writing states. Queue: ${state.last.get('write_queue') ?? 0}.`),
    forkchoice: note(secs('phase_s:block_atts', 'head_s', 'fcr_s'), 'Share of the last second spent on votes and head selection.'),
  };
}

const P2P = {
  recv: { label: 'gossip in', keys: (state) => state.keys('msgs:'), about: 'Gossip messages the node decoded in the last second' },
  sent: { label: 'relayed', keys: (state) => state.keys('verdict:').filter((k) => k.split(':')[2] === 'accept'), about: 'Messages accepted in the last second, which gossipsub passes on to its mesh' },
};

export function diagram(state, ui = {}) {
  const { arrows: sides, fmt } = p2p(state);
  const arrows = Object.entries(sides).map(([dir, { label, keys, about }]) => {
    const rate = total(state, keys(state));
    return { dir, id: `p2p:${dir}`, label, title: about, rate, value: fmt(rate) };
  });
  return svg({ flow: 'own', tiles: TILES, net: 'network', ...edges(state, ui), arrows, notes: notes(state), selected: ui.selected });
}

const UNSELECTED = '<div class="flow-side flow-unselected">select a spot or arrow</div>';

/** What is selected, over everything the browser has kept. */
function detail(state, ui, specs) {
  const gossip = p2p(state);
  const dir = ui.selected?.startsWith('p2p:') ? gossip.arrows[ui.selected.slice(4)] : null;
  const queue = QUEUES.find((q) => q.id === ui.selected);
  if (!dir && !queue) return state.meta.compare?.telemetry ? silver.detail(state, ui, specs) : UNSELECTED;
  const [ts, count] = state.buckets(dir ? dir.keys(state) : queue.count);
  const slots = [];
  const chart = (key, title, label, values, fmt) => {
    specs.set(key, { labels: [label], data: [ts, values], fmt, spanGaps: true });
    slots.push(chartSlot(key, title));
  };
  for (const [key, title, t] of [['flow-wait', 'queue wait, mean', queue?.wait], ['flow-work', 'handler time, mean', queue?.work]]) {
    if (t) chart(key, `${title} per 1 s bucket`, 'mean', state.meanBuckets(...t), fmtMs);
  }
  if (dir) chart('flow-count', 'per second, 1 s buckets', gossip.unit, count, gossip.fmt);
  else chart('flow-count', 'messages per second, 1 s buckets', 'msgs/s', count, fmtRate);
  const title = dir ? dir.label : `${TILES[queue.from].label} → ${TILES[queue.to].label}: ${queue.name}`;
  return `<div class="flow-side">${detailPanel(escape(title), `<div class="flow-charts">${slots.join('')}</div>`)}</div>`;
}

/** The arrows' numbers: bytes where the node counts them. */
function p2p(state) {
  if (!state.hasBytes()) return { arrows: P2P, unit: 'msgs/s', fmt: fmtRate };
  return {
    unit: 'bytes/s',
    fmt: fmtBytesRate,
    arrows: {
      recv: { label: 'gossip in', keys: () => state.keys('bytes_in:'), about: 'Gossip received in the last second, repeated copies included' },
      sent: { label: 'gossip out', keys: () => state.keys('bytes_out:'), about: 'Gossip sent in the last second, once per peer' },
    },
  };
}

/** Both clients' diagrams, on the same scales. */
function pair(state, ui) {
  const sides = [diagram(state, ui), silver.diagram(state, ui)];
  const cells = state.clients().map((name, i) => `<div><h3 style="color:${colour(i)}">${escape(name)}</h3>${sides[i]}</div>`);
  return `<div class="flow-pair">${cells.join('')}</div>`;
}

export function render(state, ui, specs) {
  const both = state.meta.compare?.telemetry;
  const moved = Object.values(LAYOUTS).some((layout) => !layout.isDefault());
  const reset = moved ? '<div class="subtabs"><button type="button" data-reset-layout>reset layout</button></div>' : '';
  const widths = [1, 10, 100, 1e3, 1e4, 1e5].map((r) => widthSwatch(rateWidth(r), fmtRate(r))).join('');
  const side = detail(state, ui, specs) || UNSELECTED;
  const body = both ? `${pair(state, ui)}${side}` : `<div class="flow-cols"><div class="flow-col">${diagram(state, ui)}${side}</div></div>`;
  return `<section class="flow">${body}
    <div class="flow-legend">
      <div><span class="meta">spot colour: the receiver's time per message</span> <span class="ramp">100ns ${colourRamp()} 300ms</span> <span class="meta">grey: nothing this second · hover a spot for its name, click for its history · hover a line to split it · drag a box to move it</span></div>
      <div><span class="meta">line width and orange shade: messages/s · spot size: its own messages/s</span> ${widths}</div>
      <div class="meta">Counted by the node over the last second. Votes on attestation subnets stop at Checks: once verified they are relayed, not imported.</div>
      ${both ? silver.reading(state.hasBytes()) : ''}
    </div></section>${reset}`;
}

export function click(target, ui) {
  // The click that ends a drag is not a selection.
  if (ui.dragged) {
    ui.dragged = false;
    return;
  }
  if (target.closest('[data-reset-layout]')) return Object.values(LAYOUTS).forEach((layout) => layout.reset());
  if (target.closest('[data-close-detail]')) {
    ui.selected = null;
    return;
  }
  const key = target.closest('[data-q]')?.dataset.q;
  if (key) ui.selected = ui.selected === key ? null : key;
}

export function hover(target, ui) {
  ui.hover = target.closest?.('.flow [data-q]')?.dataset.q ?? null;
  const trunk = target.closest?.('.flow [data-trunk]')?.dataset.trunk ?? null;
  // A spot on a line that is not split yet must stay under the pointer.
  ui.trunk = target.closest?.('.edge') && ui.trunk !== trunk ? null : trunk;
}

/** A pointer event in the coordinates of diagram `el`. */
function pointAt(el, e) {
  const ctm = el.getScreenCTM();
  return ctm ? new DOMPoint(e.clientX, e.clientY).matrixTransform(ctm.inverse()) : null;
}

export function dragStart(e, ui) {
  ui.dragged = false;
  const tile = e.target.closest?.('.flow .node[data-tile]')?.dataset.tile;
  const el = tile && e.target.closest('svg');
  const p = el && pointAt(el, e);
  if (!p) return false;
  const layout = LAYOUTS[el.dataset.flow];
  const at = layout.tiles[tile];
  ui.drag = { el, layout, tile, dx: at.x - p.x, dy: at.y - p.y, moved: false };
  return true;
}

export function dragMove(e, ui) {
  const p = ui.drag && pointAt(ui.drag.el, e);
  if (!p) return false;
  ui.drag.layout.move(ui.drag.tile, p.x + ui.drag.dx, p.y + ui.drag.dy);
  ui.drag.moved = true;
  return true;
}

export function dragEnd(ui) {
  if (ui.drag?.moved) ui.drag.layout.save();
  ui.dragged = ui.drag?.moved ?? false;
  ui.drag = null;
}
