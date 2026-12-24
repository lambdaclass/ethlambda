// Gossip pane, traffic view: messages per topic over the current slot, binned
// per 100 ms and stacked. Adapted from gattaca-com/silver, MIT, see
// LICENSE-silver.

import { blockX } from './slot_charts.js';
import { escape, fmtCount, tabs } from './view.js';

/** Fixed order, so a topic keeps its colour and its place in the stack. */
export const TOPICS = [
  'beacon_attestation', 'beacon_aggregate_and_proof', 'sync_committee_contribution_and_proof', 'beacon_block',
  'data_column_sidecar', 'payload_attestation_message', 'execution_payload', 'execution_payload_bid',
  'proposer_preferences', 'voluntary_exit', 'proposer_slashing', 'bls_to_execution_change',
];
/** The rarest topics share the grey after the eight series colours. */
const GREY = 8;
/** Topics that are one per subnet. */
const SUBNETS = new Set(['beacon_attestation', 'data_column_sidecar']);
export const topicName = (topic) => (SUBNETS.has(topic) ? `${topic}_*` : topic);

const DIRS = { recv: 'received', relayed: 'accepted and relayed' };
/** Room left for the pane's tabs above the chart. */
const CHROME_PX = 240;

function counters(state, dir, topic) {
  return dir === 'recv' ? [`msgs:${topic}`] : state.keys(`verdict:${topic}:accept`);
}

/** Each layer's top edge sits on the one beneath. */
function stack(layers) {
  let below = null;
  return layers.map(({ ys }) => {
    below = ys.map((v, i) => (v === null && (below?.[i] ?? null) === null ? null : (v ?? 0) + (below?.[i] ?? 0)));
    return below;
  });
}

export function trafficChart(state, dir, hidden = new Set()) {
  const w = state.slotWindow();
  const topics = TOPICS.map((topic, i) => {
    const colour = Math.min(i, GREY);
    const ys = state.binned(counters(state, dir, topic), w);
    return { topic, colour, ys, total: ys.reduce((sum, v) => sum + (v ?? 0), 0) };
  }).filter(({ topic }) => state.columns.has(`msgs:${topic}`));
  const layers = topics.filter(({ topic }) => !hidden.has(topic));
  const tops = stack(layers);
  // Tallest first, so each lower layer is drawn over the one above it.
  const order = layers.map((_, i) => i).reverse();
  const x = blockX(state, w);
  const spec = {
    labels: order.map((i) => topicName(layers[i].topic)),
    data: [w.xs, ...order.map((i) => tops[i])],
    colourOf: order.map((i) => layers[i].colour),
    fill: true,
    fmt: fmtCount,
    height: Math.max(320, window.innerHeight - CHROME_PX),
    legend: false,
    xSeconds: true,
    xRange: [0, w.slotS],
    spanGaps: true,
    markers: x === null || !order.length ? [] : [{ x, series: 0 }],
    cornerLabels: order.map((i) => `${topicName(layers[i].topic)} ${fmtCount(layers[i].total)}`),
  };
  return { spec, slot: w.slot, topics };
}

export const swatch = (colour) => `<i class="swatch" style="background:${colour === null ? 'none' : `var(--series-${colour + 1})`}"></i>`;

export function render(state, ui, specs) {
  ui.dir ??= 'recv';
  ui.hidden ??= new Set();
  const { spec, slot, topics } = trafficChart(state, ui.dir, ui.hidden);
  specs.set('gossip-traffic', spec);
  const rows = topics.map(({ topic, colour, total }) => {
    const on = !ui.hidden.has(topic);
    return `<tr class="${on ? 'picked' : ''}" data-traffic-topic="${escape(topic)}"><td>${swatch(on ? colour : null)}${escape(topicName(topic))}</td><td class="num">${fmtCount(total)}</td></tr>`;
  });
  return `${tabs(Object.keys(DIRS).map((d) => [d, d]), ui.dir, 'data-dir')}
    <div class="gossip-traffic">
      <section><table class="dense"><thead><tr><th>topic</th><th class="num">slot</th></tr></thead><tbody>${rows.join('')}</tbody></table></section>
      <div><p class="meta">messages ${DIRS[ui.dir]} per 100 ms, slot ${slot}</p><div class="chart" data-chart="gossip-traffic"></div></div>
    </div>`;
}

export function click(target, ui) {
  const dir = target.closest('[data-dir]')?.dataset.dir;
  if (dir) ui.dir = dir;
  const topic = target.closest('[data-traffic-topic]')?.dataset.trafficTopic;
  if (topic && !ui.hidden.delete(topic)) ui.hidden.add(topic);
}
