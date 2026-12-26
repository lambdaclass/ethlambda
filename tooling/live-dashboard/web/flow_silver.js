// Silver's side of the Data flow pane: the messages between its tiles, from
// its own telemetry program. Adapted from gattaca-com/silver, MIT, see
// LICENSE-silver.

import { Layout, chartSlot, detailPanel, drawTrunks, handlerStep, rateWidth, spotRadius, svg } from './flow_layout.js';
import { escape, fmtBytesRate, fmtMs, fmtRate } from './view.js';

/** By the names Silver gives its tiles. Each stands where ethlambda's nearest
 *  part does. */
const TILES = {
  NetworkTile: { label: 'Network', x: 75, y: 230, about: 'QUIC, gossip and request/response traffic.' },
  Controller: { label: 'Control', x: 240, y: 40, about: 'Gossip rules, peers and syncing.' },
  DataColumnsTile: { label: 'DataColumns', x: 520, y: 40, about: 'Checks and rebuilds data columns.' },
  ApplicationBoundaryTile: { label: 'API', x: 240, y: 420, about: 'The execution client and the Beacon API.' },
  StorageTile: { label: 'Storage', x: 520, y: 420, about: 'Blocks, columns and states on disk.' },
  BeaconStateTile: { label: 'BeaconState', x: 685, y: 230, about: 'Imports blocks, checks votes and picks the head.' },
};
export const LAYOUT = new Layout('ethlambda-live.silver-layout.v1', TILES);

/** How to read the two side by side; `bytes`: whether ethlambda counts them. */
export const reading = (bytes) => `<div class="meta">The two are built differently, so a box on one side has no exact twin on the other: ethlambda splits out Checks and Fork choice, Silver does both in BeaconState, data column checks aside. Its messages also include request/response and peer upkeep, which ethlambda's do not.</div>
  <div class="meta">ethlambda's times are means, Silver's are medians. The arrows on the left are ${bytes ? "ethlambda's gossip in bytes, and all of Silver's p2p traffic in bytes" : "ethlambda's gossip in messages, but all of Silver's p2p traffic in bytes"}. A message Silver sends to several tiles counts once per tile.</div>`;

const P2P = { recv: ['p2p in', 0], sent: ['p2p out', 1] };
const id = (name) => `silver:${name}`;

/** `{consumer}-{producer}-{message}`; null unless between two known tiles. */
function parse(name) {
  const [to, from, message, more] = name.split('-');
  return !more && TILES[to] && TILES[from] && to !== from && message ? { from, to, message } : null;
}

/** Every pair seen since the page opened, so a spot keeps its place. */
const seen = new Map();

export function diagram(state, ui) {
  if (!state.silver) {
    return '<p class="empty">Silver\'s telemetry is not running. It stops with Silver, and after an update it returns once rebuilt.</p>';
  }
  const { pairs, busy, p2p } = state.silver;
  for (const second of seen.size ? [state.silver] : state.silverSeconds) {
    for (const name of Object.keys(second.pairs)) if (!seen.has(name)) seen.set(name, parse(name));
  }
  const names = [...seen].filter(([, pair]) => pair).sort(([a], [b]) => (a < b ? -1 : 1));
  const items = names.map(([name, { from, to, message }]) => {
    const [rate, wait, work] = pairs[name] ?? [0, null, null];
    const chosen = id(name) === ui.selected;
    return {
      fromName: from, toName: to, rate, counted: true, fill: rate ? `qf${handlerStep(work)}` : 'qf-idle',
      r: spotRadius(rate ? rateWidth(rate) : 1.5), show: id(name) === ui.hover, mark: chosen ? 'selected' : '', pinned: chosen,
      attrs: `data-q="${escape(id(name))}"`, label: `${message} ${rate ? fmtRate(rate) : 'idle'}`,
      title: [`${TILES[from].label} → ${TILES[to].label}: ${message}`, rate ? fmtRate(rate) : 'nothing this second',
        `queue wait ${fmtMs(wait)}`, `handler ${fmtMs(work)}`].join('\n'),
    };
  });
  const notes = Object.fromEntries(Object.keys(TILES).map((name) => [name, {
    busy: busy[name] ?? 0, line: name in busy ? `busy ${(busy[name] * 100).toFixed(busy[name] < 0.095 ? 1 : 0)}%` : '',
    title: 'Share of the last second this tile spent working, on its own thread.',
  }]));
  const arrows = Object.entries(P2P).map(([dir, [label, i]]) => (
    { dir, id: id(`p2p-${dir}`), label, title: 'All p2p traffic in the last second', rate: p2p[i], value: fmtBytesRate(p2p[i]) }));
  return svg({ flow: 'silver', tiles: TILES, net: 'NetworkTile', ...drawTrunks(TILES, items, rateWidth, ui.trunk), arrows, notes, selected: ui.selected });
}

/** What is selected, over everything the browser has kept; '' if nothing is. */
export function detail(state, ui, specs) {
  const name = ui.selected?.startsWith('silver:') ? ui.selected.slice('silver:'.length) : null;
  if (!name) return '';
  const ts = state.silverSeconds.map((s) => s.t);
  const slots = [];
  const chart = (key, title, label, value, fmt) => {
    specs.set(key, { labels: [label], data: [ts, state.silverSeconds.map(value)], fmt, spanGaps: true });
    slots.push(chartSlot(key, title));
  };
  const arrow = P2P[name.replace('p2p-', '')];
  let title;
  if (arrow) {
    title = arrow[0];
    chart('flow-count', 'bytes per second', 'bytes/s', (s) => s.p2p[arrow[1]], fmtBytesRate);
  } else {
    const { from, to, message } = seen.get(name);
    title = `${TILES[from].label} → ${TILES[to].label}: ${message}`;
    chart('flow-wait', 'queue wait, median of each second', 'median', (s) => s.pairs[name]?.[1] ?? null, fmtMs);
    chart('flow-work', 'handler time, median of each second', 'median', (s) => s.pairs[name]?.[2] ?? null, fmtMs);
    chart('flow-count', 'messages per second', 'msgs/s', (s) => s.pairs[name]?.[0] ?? 0, fmtRate);
  }
  return `<div class="flow-side">${detailPanel(escape(title), `<div class="flow-charts">${slots.join('')}</div>`)}</div>`;
}
