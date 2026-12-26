// Slots pane: the current slot's charts, then every block's import as a strip
// on a shared seconds-into-slot axis. Opening a strip unfolds its steps.
// Adapted from gattaca-com/silver, MIT, see LICENSE-silver.

import { slotCharts } from './slot_charts.js';
import { escape, fmtMs } from './view.js';

const FOLD = { leaf: '  ', closed: '▸ ', open: '▾ ' };
const SHOWN = 40;
/** Past this the link batches events, so column times bunch together. */
const FAR_MS = 20;

/** The steps of an import, in the order a block crosses them. */
const STEPS = [
  { label: 'decode + gossip checks', cls: 'c-validate', phases: ['decode'] },
  { label: 'import checks', cls: 'c-dawait', open: 'checks', phases: ['queue', 'defer', 'admit', 'guards', 'parent_wait', 'cascade_wait', 'da_check'] },
  { label: 'waiting for columns', cls: 'c-custody', phases: ['columns_wait'] },
  { label: 'stf', cls: 'c-stf', open: 'stf', phases: ['cl'] },
  { label: 'waiting for el', cls: 'c-optimistic', phases: ['el_wait'] },
  { label: 'store', cls: 'c-apply', phases: ['store', 'writer_wait'] },
  { label: 'votes in the block', cls: 'c-custody', phases: ['block_atts'] },
];
const ms = (slot, phases) => phases.reduce((sum, p) => sum + (slot.phases[p] ?? 0), 0);

/** When the block arrived and was imported, ms into its slot. The import event
 *  is the fixed point; the node's own timer reaches back from it. */
export function span(slot, state) {
  if (slot.imported === null || !slot.phases.total) return null;
  const end = slot.imported - state.delayOf(slot);
  return { start: end - slot.phases.total, end };
}

/** Preorder walk of a slot's open rows: `{ key, label, start, end, cls }`; a
 *  row without `start` has a length only. */
function walk(slot, state, open) {
  const root = slot.root;
  const isOpen = (group) => open.has(`${root}|${group}`);
  const delay = state.delayOf(slot);
  const whole = span(slot, state);
  const seen = (slot.gossip ?? slot.imported) - delay;
  const rows = [{ key: 'block', opens: 'block', depth: 0, cls: 'c-strip', start: whole?.start ?? seen, end: whole?.end ?? seen, partial: !whole }];
  const add = (depth, row) => rows.push({ depth, ...row });
  if (!isOpen('block')) return rows;

  const columns = slot.columns.map(([index, at]) => [index, at - delay]).sort((a, b) => a[1] - b[1]);
  if (columns.length) {
    add(1, { key: 'cols', opens: 'cols', label: 'data columns', cls: 'c-da', start: columns[0][1], end: columns.at(-1)[1], note: `${columns.length} cols` });
    if (isOpen('cols')) {
      for (const [index, at] of columns) add(2, { key: `col${index}`, parent: 'cols', label: `column ${index}`, cls: 'c-da', start: at, end: at, instant: true });
    }
  }
  if (!whole) return rows;
  let at = whole.start;
  for (const step of STEPS) {
    const start = at;
    at += ms(slot, step.phases);
    if (at === start) continue;
    add(1, { key: step.label, opens: step.open, label: step.label, cls: step.cls, start, end: at });
    if (step.open === 'stf') {
      if (isOpen('stf')) {
        const parts = Object.entries(slot.phases).filter(([p]) => p.startsWith('stf:')).sort((a, b) => b[1] - a[1]);
        for (const [p, took] of parts) add(2, { key: p, parent: 'stf', label: p.slice(4).replaceAll('_', ' '), cls: 'c-stf', took });
      }
      // From gloas the payload comes after the block, in its own envelope.
      if (slot.phases.el && !isGloas(state, slot.slot)) add(1, { key: 'el', label: 'el, alongside', cls: 'c-valid', start, end: start + slot.phases.el });
    } else if (step.open && isOpen(step.open)) {
      let from = start;
      for (const p of step.phases.filter((p) => slot.phases[p])) {
        add(2, { key: p, parent: step.open, label: p.replaceAll('_', ' '), cls: step.cls, start: from, end: (from += slot.phases[p]) });
      }
    }
  }
  if (slot.head !== null) add(1, { key: 'head', label: 'new head', cls: 'c-valid', start: slot.head - delay, end: slot.head - delay, instant: true });
  return rows;
}

/** `rows[].start/end` as bars on a `[0, range]` ms axis. */
export function bar({ start, end, cls }, range) {
  if (start === undefined || start >= range) return '';
  const pct = (v) => (Math.max(0, Math.min(v, range)) / range) * 100;
  return `<i class="${cls}" style="left:${pct(start).toFixed(3)}%;width:max(${(pct(end) - pct(start)).toFixed(3)}%,2px)"></i>`;
}

export function ticks(range) {
  const marks = [];
  for (let s = 0; s * 1000 < range; s++) marks.push(`<span style="left:${((s * 1000) / range) * 100}%">${s}s</span>`);
  return `<div class="ticks">${marks.join('')}</div>`;
}

const isGloas = (state, slot) => slot >= (state.meta.gloas_slot ?? Infinity);
/** Attesters vote for this block if it is the head by then. Gloas moves it
 *  earlier in the slot. */
export const deadline = (state, slot) => state.meta.attestation_due_ms[isGloas(state, slot) ? 1 : 0];
/** Wide enough for the deadline of `slot`, the newest shown. */
export const axisRange = (state, slot, ends) => Math.max(deadline(state, slot), ...ends) * 1.05;
export const margin = (left) => `<td class="num ${left >= 0 ? 'c-valid' : 'c-invalid'}">${left >= 0 ? '+' : ''}${fmtMs(left)}</td>`;
const wall = (state, slot, at) => new Date((state.meta.genesis_time + slot * (state.meta.slot_ms / 1000)) * 1000 + at).toISOString().slice(11, 23);

export function render(state, ui, specs) {
  ui.open ??= new Set();
  ui.hidden ??= new Set();
  const charts = slotCharts(state, specs, ui.hidden);
  const title = 'block pipeline: arrival → imported';
  const recent = state.slots.filter((s) => s.imported !== null || s.gossip !== null).sort((a, b) => b.slot - a.slot).slice(0, SHOWN);
  const rows = recent.flatMap((slot) => walk(slot, state, ui.open).map((row) => ({ slot, row, id: `${slot.root}|${row.key}` })));
  ui.rows = rows;
  if (!rows.length) return `${charts}<h2>${title}</h2><p class="empty">no blocks observed yet</p>`;

  const range = axisRange(state, recent[0].slot, rows.filter(({ row }) => row.key === 'block').map(({ row }) => row.end));
  const sel = rows.find((r) => r.id === ui.selected);
  const chosen = sel?.row.start === undefined ? '' : `: selected ${wall(state, sel.slot.slot, sel.row.start)} → ${wall(state, sel.slot.slot, sel.row.end)}`;
  const body = rows.map(({ slot, row, id }, i) => {
    const strip = row.key === 'block';
    const isOpen = row.opens && ui.open.has(`${slot.root}|${row.opens}`);
    const fold = FOLD[row.opens ? (isOpen ? 'open' : 'closed') : 'leaf'];
    const timed = row.start !== undefined;
    const time = (v) => (timed ? fmtMs(v) : '-');
    const took = row.took ?? row.end - row.start;
    const length = row.partial ? (slot.imported === null ? 'importing' : 'no breakdown') : row.instant ? '' : fmtMs(took);
    const epoch = strip && slot.slot % state.meta.slots_per_epoch === 0 ? ' epoch' : '';
    const cls = [ui.open.has(`${slot.root}|block`) ? ' open' : '', id === ui.selected ? ' sel' : '', strip ? ' strip' : ''].join('');
    return `<tr class="ev${cls}" data-row="${i}">
      <td class="label${epoch}">${'  '.repeat(row.depth)}${fold}${strip ? slot.slot : escape(row.label)}</td>
      <td class="meta">${strip ? escape(slot.root.slice(2, 10)) : ''}</td>
      <td>${timed ? wall(state, slot.slot, row.start) : '-'}</td><td class="num">${time(row.start)}</td><td class="num">${time(row.end)}</td>
      <td class="axis"><div class="track">${bar(row, range)}</div></td>
      <td class="${row.cls}">${[length, row.note].filter(Boolean).join(' ')}</td>
      ${strip && slot.imported !== null ? margin(deadline(state, slot.slot) - row.end) : '<td></td>'}
      <td>${strip ? (slot.reorg ? 'reorg' : slot.gossip === null ? 'sync' : 'gossip') : ''}</td></tr>`;
  });
  const link = Math.abs(state.delay) > FAR_MS
    ? ` The collector runs away from the node and hears events about ${Math.round(state.delay)} ms late; blocks are put back in place, but columns can still bunch up.` : '';
  return `${charts}<h2>${title}${chosen}</h2>
    <section><table class="dense events"><thead><tr><th>slot/component</th><th>root</th><th>time</th><th class="num">start</th><th class="num">end</th>
      <th class="axis">${ticks(range)}</th><th>duration</th><th class="num">deadline</th><th>source</th></tr></thead>
      <tbody>${body.join('')}</tbody></table></section>
    <p class="meta">Durations are the node's own timers. The stf's parts overlap, so they have lengths but no place on the axis.${link}</p>`;
}

function toggle({ slot, row }, ui) {
  const group = row.opens ?? row.parent ?? 'block';
  const key = `${slot.root}|${group}`;
  if (!ui.open.delete(key)) ui.open.add(key);
}

export function click(target, ui) {
  const client = target.closest('[data-client]')?.dataset.client;
  if (client && !ui.hidden.delete(client)) ui.hidden.add(client);
  const row = ui.rows?.[target.closest('[data-row]')?.dataset.row];
  if (!row) return;
  ui.selected = row.id;
  toggle(row, ui);
}

/** ↑/↓ move the selection, Enter opens and folds. */
export function key(k, ui) {
  const rows = ui.rows ?? [];
  if (!rows.length || !['ArrowDown', 'ArrowUp', 'Enter'].includes(k)) return false;
  const at = rows.findIndex((r) => r.id === ui.selected);
  if (k === 'Enter') {
    if (at < 0) return false;
    toggle(rows[at], ui);
  } else {
    const next = at < 0 ? 0 : (at + (k === 'ArrowDown' ? 1 : -1) + rows.length) % rows.length;
    ui.selected = rows[next].id;
  }
  return true;
}
