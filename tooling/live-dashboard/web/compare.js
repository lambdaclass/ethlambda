// Two clients side by side. Each pair is [slot, block, head, block, head]: the
// configured node's arrivals, then the other client's, in ms into the slot.

import { attestations, clientLegend } from './slot_charts.js';
import { axisRange, bar, deadline, margin, ticks } from './slots.js';
import { colour, escape, fixed, fmtGb, fmtMs, fmtSecs, int, percentile, tabs } from './view.js';

const WINDOWS = [['1', 'last hour'], ['3', '3 hours'], ['6', '6 hours']];
const HEAD = [2, 4];
const SHOWN = 15;
const HEIGHT = 200;

function lastHours(state, hours) {
  const newest = state.pairs.at(-1)?.[0] ?? 0;
  return state.pairs.filter((p) => p[0] > newest - (hours * 3600000) / state.meta.slot_ms);
}

const build = (v) => v?.split('/')[1]?.split('-').slice(0, 3).join('-') ?? '·';

export function headTable(state, hours) {
  const pairs = lastHours(state, hours);
  const versions = state.compare?.versions ?? [];
  const rows = state.clients().map((name, i) => {
    const heads = pairs.map((p) => p[HEAD[i]]);
    const first = pairs.filter((p) => p[HEAD[i]] < p[HEAD[1 - i]]).length;
    const cells = [50, 90, 99].map((q) => `<td class="num">${fmtMs(percentile(heads, q))}</td>`).join('');
    return `<tr style="color:${colour(i)}"><td>${escape(name)}</td>${cells}<td class="num">${pairs.length ? `${((first / pairs.length) * 100).toFixed(0)}%` : '·'}</td><td class="num meta">${pairs.length}</td><td class="meta">${escape(build(versions[i]))}</td></tr>`;
  });
  return `<section><table class="apply-big"><thead><tr><th>client</th><th class="num">p50</th><th class="num">p90</th><th class="num">p99</th><th class="num" title="Slots where this client had the new head before the other">first</th><th class="num">slots</th><th>build</th></tr></thead><tbody>${rows.join('')}</tbody></table></section>`;
}

/** The latest slots, a mark per client at its new head. Not drawn from the
 *  `block` event: ethlambda sends that once imported, Silver before. */
function strips(state) {
  const latest = state.pairs.slice(-SHOWN).reverse();
  if (!latest.length) return '<p class="empty">waiting for a slot measured on both nodes</p>';
  const range = axisRange(state, latest[0][0], latest.flatMap((p) => [p[2], p[4]]));
  const rows = latest.flatMap((p) => state.clients().map((name, i) => {
    const end = p[HEAD[i]];
    const lead = p[HEAD[1 - i]] - end;
    return `<tr class="ev${i ? '' : ' strip'}"><td>${i ? '' : p[0]}</td><td style="color:${colour(i)}">${escape(name)}</td>
      <td class="num">${fmtMs(end)}</td>
      <td class="axis" style="color:${colour(i)}"><div class="track">${bar({ start: end, end, cls: 'mark' }, range)}</div></td>
      <td class="num ${lead > 0 ? 'c-valid' : 'c-pending'}">${lead > 0 ? `first by ${fmtMs(lead)}` : ''}</td>${margin(deadline(state, p[0]) - end)}</tr>`;
  }));
  return `<section><table class="dense events"><thead><tr><th>slot</th><th>client</th><th class="num">head</th><th class="axis">${ticks(range)}</th><th class="num">lead</th><th class="num">deadline</th></tr></thead><tbody>${rows.join('')}</tbody></table></section>`;
}

function specsFor(state, pairs, hours, specs) {
  const names = state.clients();
  const time = (slot) => state.meta.genesis_time + slot * (state.meta.slot_ms / 1000);
  // One bar per slot; over hours, one per stretch of slots, at its median.
  const every = Math.ceil(pairs.length / 150);
  const groups = Array.from({ length: Math.ceil(pairs.length / every) }, (_, i) => pairs.slice(i * every, (i + 1) * every));
  const lead = groups.map((g) => percentile(g.map((p) => p[4] - p[2]), 50));
  const cap = Math.max(50, percentile(lead.map(Math.abs), 98) ?? 0);
  specs.set('cmp-lead', {
    labels: [`${names[0]} first`, `${names[1]} first`], fmt: (v) => `${Math.round(Math.abs(v))}ms`, height: HEIGHT, yBars: true, yRange: [-cap, cap],
    data: [groups.map((g) => time(g.at(-1)[0])), lead.map((v) => (v >= 0 ? v : null)), lead.map((v) => (v < 0 ? v : null))],
  });
  const xs = Array.from({ length: 101 }, (_, i) => i * 0.04);
  specs.set('cmp-ready', {
    labels: names, fmt: (v) => `${Math.round(v)}%`, height: HEIGHT, xSeconds: true, xRange: [0, 4], yRange: [0, 100],
    data: [xs, ...HEAD.map((h) => xs.map((x) => (pairs.filter((p) => p[h] <= x * 1000).length / pairs.length) * 100))],
  });
  const since = state.now() - hours * 3600;
  for (const [key, scale, fmt] of [['cpu', 1, (v) => v.toFixed(2)], ['memory', 1e9, (v) => `${v.toFixed(1)} GB`]]) {
    const series = (state.compare?.[key] ?? [[], []]).map((points) => new Map(points));
    const ts = [...new Set(series.flatMap((m) => [...m.keys()]))].filter((t) => t >= since).sort((a, b) => a - b);
    specs.set(`cmp-${key}`, { labels: names, fmt, height: HEIGHT, spanGaps: true, data: [ts, ...series.map((m) => ts.map((t) => (m.has(t) ? m.get(t) / scale : null)))] });
  }
  return every;
}

function figures(state) {
  const f = state.compare?.figures;
  if (!f) return '';
  const exact = (v) => (v === null ? '·' : `${v.toFixed(2)}ms`);
  const rows = [
    ['cpu cores, mean', 'cpu', (v) => fixed(v, 2)], ['memory, mean', 'memory', fmtGb], ['threads', 'threads', int], ['disk used by the consensus client', 'disk', fmtGb], ['peers', 'peers', int],
    ['api: head block header, mean', 'api_head_header', exact], ['api: sync status, mean', 'api_syncing', exact], ['api: finality checkpoints, mean', 'api_finality', exact],
    ['execution client per payload (should match)', 'el_payload', fmtMs], ['up', 'started', (v) => (v === null ? '·' : fmtSecs(state.now() - v))],
  ].map(([name, key, fmt]) => `<tr><td>${name}</td>${[0, 1].map((i) => `<td class="num">${fmt(f[key][i])}</td>`).join('')}</tr>`);
  const heads = state.clients().map((n, i) => `<th class="num" style="color:${colour(i)}">${escape(n)}</th>`).join('');
  return `<h2>resources <span class="meta">last hour</span></h2><section><table class="dense"><thead><tr><th></th>${heads}</tr></thead><tbody>${rows.join('')}</tbody></table></section>`;
}

const card = (key, title) => `<div class="panel"><h3>${title}</h3><div class="chart" data-chart="${key}"></div></div>`;

export function render(state, ui, specs) {
  ui.hours ??= '1';
  ui.hidden ??= new Set();
  const [ours, theirs] = state.clients().map(escape);
  const votes = attestations(state, specs, 'cmp-votes', HEIGHT, ui.hidden);
  const hours = Number(ui.hours);
  // The history moves once a slot: no need to work it out at every redraw.
  const stamp = `${ui.hours}|${state.pairs.at(-1)?.[0]}|${state.pairs.length}|${state.compare?.cpu[0].length}|${state.compare?.cpu[0].at(-1)?.[0]}`;
  if (ui.stamp !== stamp && state.pairs.length) {
    ui.stamp = stamp;
    ui.specs = new Map();
    ui.every = specsFor(state, lastHours(state, hours), hours, ui.specs);
  }
  for (const [key, spec] of ui.specs ?? []) specs.set(key, spec);
  return `<p class="meta">${escape(state.meta.compare.setup)}</p>${tabs(WINDOWS, ui.hours, 'data-hours')}
    <h2>new head ready <span class="meta">into the slot</span></h2>${headTable(state, hours)}
    <div class="panel home-rows"><h3>${votes}</h3><div class="chart" data-chart="cmp-votes"></div>${clientLegend(state, ui.hidden)}</div>
    <h2>latest slots <span class="meta">new head, timed on each node's own host</span></h2>${strips(state)}
    <div class="duo">
      ${card('cmp-lead', `who had the new head first, and by how much${ui.every > 1 ? `, median of each ${ui.every} slots` : ''}`)}
      ${card('cmp-ready', 'share of slots with the new head by each time')}
      ${card('cmp-cpu', 'cpu cores')}${card('cmp-memory', 'memory')}
    </div>
    ${figures(state)}
    <h2>reading this fairly</h2>
    <ul class="meta">
      <li>Head times come from the same observer on each host, listening for the standard Beacon API head event. Each client decides when to send it.</li>
      <li>The nodes have different peers, so a block can reach one first. That is part of the gap; trust the median over many slots, not one.</li>
      <li>The live chart counts single_attestation events as they reach this page's collector, so a slow link to either node shows up in its line. Each node follows its own attestation subnets.</li>
      <li>CPU and memory cover the consensus client alone. Disk depends on how much history each keeps.</li>
      <li>This page reads ${ours}'s metrics several times a second. That small cost counts against ${ours}.${state.meta.compare.telemetry ? ` ${theirs}'s data flow comes from a separate program that reads its memory, and what that uses is not counted in its CPU or memory here.` : ` It reads ${theirs}'s not at all.`}</li>
    </ul>`;
}

export function click(target, ui) {
  const hours = target.closest('[data-hours]')?.dataset.hours;
  if (hours) ui.hours = hours;
  const client = target.closest('[data-client]')?.dataset.client;
  if (client && !ui.hidden.delete(client)) ui.hidden.add(client);
}
