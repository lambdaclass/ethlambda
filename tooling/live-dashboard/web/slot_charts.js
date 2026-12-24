// Charts of the current slot, filling in as it goes: 100 ms bins on a fixed
// axis of the slot's seconds, restarting at the next one.
// Adapted from gattaca-com/silver, MIT, see LICENSE-silver.

import { escape, fmtCount } from './view.js';

const HEIGHT = 160;
/** `.slot-charts` row gap and `.meta` height + margin in style.css: the right
 *  chart spans both left rows. */
const RIGHT_HEIGHT = 2 * HEIGHT + 16 + 8;

const sum = (ys) => ys.reduce((total, v) => total + (v ?? 0), 0);

/** `lines`: `{ label, ys, blockX }` in colour order. A dashed vertical marks
 *  each one's block; the corner sums what is drawn. */
export function slotSpec(w, lines, height) {
  return {
    labels: lines.map((l) => l.label),
    data: [w.xs, ...lines.map((l) => l.ys)],
    fmt: fmtCount,
    height,
    legend: false,
    xSeconds: true,
    xRange: [0, w.slotS],
    spanGaps: true,
    markers: lines.flatMap((l, i) => (l.blockX === null ? [] : [{ x: l.blockX, series: i }])),
    cornerLabels: lines.map((l) => (l.hidden ? '' : fmtCount(sum(l.ys)))),
  };
}

/** Attestations each client announced, on one axis; returns its title. */
export function attestations(state, specs, key, height, hidden = new Set()) {
  const w = state.slotWindow();
  const lines = state.clients().map((label, side) => (hidden.has(label)
    ? { label, ys: new Array(w.bins).fill(null), blockX: null, hidden: true }
    : { label, ys: state.votesBinned(side, w), blockX: state.voteBlockX(side, w) }));
  specs.set(key, slotSpec(w, lines, height));
  return `attestations per 100 ms, slot ${w.slot}`;
}

export function clientLegend(state, hidden = null) {
  const entries = state.clients().map((label, i) =>
    `<span${hidden ? ` data-client="${escape(label)}"` : ''}${hidden?.has(label) ? ' class="off"' : ''}><i style="border-top-color:var(--series-${i + 1})"></i>${escape(label)}</span>`);
  return `<div class="slot-legend">${entries.join('')}<span class="meta">dashed: its block arrives</span></div>`;
}

/** Seconds into window `w` of the block the node got this slot, if it came. */
export function blockX(state, w) {
  const block = state.slots.findLast((s) => s.slot === w.slot && s.gossip !== null);
  return block ? block.gossip / 1000 : null;
}

export function slotCharts(state, specs, hidden) {
  const w = state.slotWindow();
  const node = state.clients()[0];
  const one = (keys) => [{ label: node, ys: state.binned(keys, w), blockX: blockX(state, w) }];
  const accepted = state.keys('verdict:').filter((k) => k.split(':')[2] === 'accept');
  specs.set('slots-recv', slotSpec(w, one(state.keys('msgs:')), HEIGHT));
  specs.set('slots-relayed', slotSpec(w, one(accepted), HEIGHT));
  const votes = attestations(state, specs, 'slots-att', RIGHT_HEIGHT, hidden);
  const start = new Date(w.startS * 1000).toISOString().slice(11, 19);
  const card = (key, place, title) =>
    `<div class="${place}"><p class="meta" title="${escape(title)}">${escape(title)}</p><div class="chart" data-chart="${key}"></div></div>`;
  return `<div class="slot-charts">
    ${card('slots-recv', 'left-1', `gossip messages received per 100 ms, slot ${w.slot} from ${start} UTC`)}
    ${card('slots-relayed', 'left-2', `messages accepted and relayed per 100 ms, slot ${w.slot}`)}
    ${card('slots-att', 'right', votes)}
    ${clientLegend(state, hidden)}</div>`;
}
