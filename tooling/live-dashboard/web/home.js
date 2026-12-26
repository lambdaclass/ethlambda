// Landing pane: the numbers, then the live charts of the other panes, each a
// way into its own. Adapted from gattaca-com/silver, MIT, see LICENSE-silver.

import { headTable } from './compare.js';
import { diagram } from './flow.js';
import { dirName, swatch, topicName, trafficChart, unitOf } from './gossip_traffic.js';
import { attestations, clientLegend } from './slot_charts.js';
import { colour, escape, fmtMs, fmtSecs, int, percentile } from './view.js';

const VOTES_HEIGHT = 200;
const TRAFFIC_HEIGHT = 160;

function importTable(state) {
  const took = state.slots.map((s) => s.phases.total).filter(Boolean);
  const cells = [50, 90, 99].map((p) => `<td class="num">${fmtMs(percentile(took, p))}</td>`).join('');
  const build = state.node?.version?.split('/')[1] ?? '';
  const started = state.node?.started ? `${new Date(state.node.started * 1000).toISOString().slice(0, 19)}Z` : '';
  return `<section><table class="apply-big">
    <thead><tr><th>instance</th><th class="num">p50</th><th class="num">p90</th><th class="num">p99</th><th class="num">slots</th><th>build</th><th>started</th></tr></thead>
    <tbody><tr style="color:${colour(0)}"><td>${escape(state.meta.node)}</td>${cells}<td class="num meta">${took.length}</td><td class="meta">${escape(build)}</td><td class="meta">${started}</td></tr></tbody></table></section>`;
}

function headLine(state) {
  const { slot, startS } = state.slotWindow();
  const n = state.node ?? {};
  const items = [['network', state.meta.network], ['slot', slot], ['into it', `${(state.now() - startS).toFixed(1)}s`], ['epoch', Math.floor(slot / state.meta.slots_per_epoch)], ['head', int(n.head)],
    ['justified', int(n.justified)], ['finalized', int(n.finalized)], ['peers', int(n.peers?.connected)], ['status', n.status ?? '·'], ['up', n.started ? fmtSecs(state.now() - n.started) : '·']];
  return `<p class="head-line">${items.map(([k, v]) => `<span>${k} <b>${escape(v)}</b></span>`).join('')}</p>`;
}

function trafficCard(state, specs) {
  const unit = unitOf(state);
  let legend = '';
  const cells = ['recv', 'relayed'].map((dir) => {
    const { spec, topics } = trafficChart(state, dir, unit);
    specs.set(`home-${dir}`, { ...spec, height: TRAFFIC_HEIGHT, cornerLabels: null });
    legend ||= topics.map(({ topic, colour: c }) => `<span>${swatch(c)}${escape(topicName(topic))}</span>`).join('');
    return `<div><p class="meta">${dirName(unit, dir)}</p><div class="chart" data-chart="home-${dir}"></div></div>`;
  });
  return `<div class="home-card home-rows" data-goto="gossip" data-goto-view="traffic"><div class="home-pair">${cells.join('')}</div><div class="home-legend">${legend}</div></div>`;
}

export function render(state, _ui, specs) {
  const votes = attestations(state, specs, 'home-votes', VOTES_HEIGHT);
  const against = state.meta.compare
    ? `<h2>new head ready <span class="meta">into the slot, last hour</span></h2>${headTable(state, 1)}` : '';
  return `${headLine(state)}
    <h2>block import <span class="meta">arrival → imported</span></h2>${importTable(state)}
    ${against}
    <div class="home-card home-rows" data-goto="${state.meta.compare ? 'compare' : 'slots'}"><h3>${votes}</h3><div class="chart" data-chart="home-votes"></div>${clientLegend(state)}</div>
    <h2>gossip traffic <span class="meta">${unitOf(state)} per 100 ms</span></h2>${trafficCard(state, specs)}
    <h2>data flow</h2><div class="home-card home-rows flow" data-goto="flow">${diagram(state)}</div>`;
}
