import { DOT, escape, fmtCount, fmtSecs } from './view.js';

// [header, sort key, cell, tooltip]
const COLUMNS = [
  ['peer', (p) => p.label, (p) => escape(p.label), 'A random label, new each time the dashboard starts.'],
  ['direction', (p) => p.direction, (p) => escape(p.direction)],
  ['transport', (p) => p.transport, (p) => p.transport],
  ['ip', (p) => p.ip, (p) => `v${p.ip}`],
  ['age', (p) => p.since ?? 0, (p, now) => (p.since ? fmtSecs(now - p.since) : 'before this page'), 'Time connected, as far back as this dashboard has watched.'],
];
const AGE = 4;

export function render(state, ui) {
  ui.sort ??= AGE;
  ui.desc ??= true;
  const peers = [...(state.peers ?? [])];
  const key = COLUMNS[ui.sort][1];
  peers.sort((a, b) => (key(a) < key(b) ? -1 : key(a) > key(b) ? 1 : a.label < b.label ? -1 : 1) * (ui.desc ? -1 : 1));
  const badge = (label, n) => `<span class="badge">${escape(label)} ${n}</span>`;
  const count = (test) => peers.filter(test).length;
  const { scores = {}, columns = {}, goodbyes = {}, mesh } = state.node?.peers ?? {};
  const perColumn = Object.values(columns);
  const summary = [
    badge('inbound', count((p) => p.direction === 'inbound')), badge('outbound', count((p) => p.direction === 'outbound')),
    badge('quic', count((p) => p.transport === 'quic')), badge('tcp', count((p) => p.transport === 'tcp')),
    badge('ipv6', count((p) => p.ip === 6)), badge('in a gossip mesh', mesh ?? DOT),
  ].join('');
  const bands = Object.entries(scores).filter(([, n]) => n > 0).map(([band, n]) => badge(band.replaceAll('_', ' '), n)).join('');
  const reasons = Object.entries(goodbyes).sort((a, b) => b[1] - a[1]).slice(0, 5).map(([r, n]) => badge(r.replaceAll('_', ' '), fmtCount(n))).join('');
  const now = state.now();
  const head = COLUMNS.map(([name, , , hint], i) =>
    `<th data-sort="${i}"${hint ? ` title="${escape(hint)}"` : ''}>${name}${i === ui.sort ? (ui.desc ? ' ▼' : ' ▲') : ''}</th>`).join('');
  const body = peers.map((p) => `<tr>${COLUMNS.map(([, , cell]) => `<td>${cell(p, now)}</td>`).join('')}</tr>`).join('');
  return `<p class="summary">${peers.length} peers ${summary}</p>
    <p class="summary"><span class="meta">gossip score</span> ${bands}</p>
    ${perColumn.length ? `<p class="summary"><span class="meta">peers per data column this node keeps</span> ${badge('fewest', Math.min(...perColumn))}${badge('most', Math.max(...perColumn))}</p>` : ''}
    <p class="summary"><span class="meta">goodbyes since start</span> ${reasons}</p>
    <section><table class="dense"><thead><tr>${head}</tr></thead><tbody>${body || `<tr><td colspan="${COLUMNS.length}" class="empty">no peers yet</td></tr>`}</tbody></table></section>
    <p class="meta">Addresses and peer IDs are left out: they belong to other operators.</p>`;
}

export function click(target, ui) {
  const at = target.closest('[data-sort]')?.dataset.sort;
  if (at === undefined) return;
  ui.desc = Number(at) === ui.sort ? !ui.desc : true;
  ui.sort = Number(at);
}
