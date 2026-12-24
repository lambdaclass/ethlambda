// The page: one stream in, one pane drawn from it. Layout and behaviour after
// silver.gattaca.com (gattaca-com/silver, MIT, see LICENSE-silver).

import { LineCharts } from './chart.js';
import * as compare from './compare.js';
import * as flow from './flow.js';
import * as gossip from './gossip.js';
import * as home from './home.js';
import * as peers from './peers.js';
import * as slots from './slots.js';
import { State } from './state.js';
import { escape, patch } from './view.js';

const PANES = { home, slots, peers, gossip, flow, compare };
const LABELS = { slots: 'Slots', peers: 'Peers', gossip: 'Gossip', flow: 'Data flow' };
const TICK_MS = 100;
/** Panes that draw nothing within a slot. */
const SLOW = { peers: 1000 };
const EVENTS = ['slot', 'sample', 'votes', 'pairs', 'node', 'peers', 'compare', 'delay', 'connected', 'metrics', 'silver'];

const root = document.getElementById('pane');
const nav = document.getElementById('nav');
const status = document.getElementById('status');
const themeButton = document.getElementById('theme');
/** Per-pane view state (tab, sort, open rows), kept across reconnects. */
const ui = Object.fromEntries(Object.keys(PANES).map((pane) => [pane, {}]));

let state = null;
let active = null;
let charts = null;
let lastRender = 0;

function render() {
  if (!state || document.hidden) return;
  lastRender = performance.now();
  const specs = new Map();
  patch(root, PANES[active].render(state, ui[active], specs));
  charts.mount(root, specs);
}

function show() {
  if (!state) return;
  document.title = `ethlambda live: ${state.meta.network}`;
  const available = Object.keys(PANES).filter((p) => p !== 'compare' || state.meta.compare);
  const wanted = location.hash.slice(1);
  const next = available.includes(wanted) ? wanted : 'home';
  if (next !== active) {
    active = next;
    root.replaceChildren();
    charts?.clear();
    charts = new LineCharts();
    window.scrollTo(0, 0);
  }
  const label = (p) => LABELS[p] ?? `vs ${state.meta.compare.clients[1]}`;
  patch(nav, available.filter((p) => p !== 'home').map((p) =>
    `<a href="#${p}"${p === active ? ' class="active" aria-current="page"' : ''}>${escape(label(p))}</a>`).join(''));
  render();
}

function showStatus(text, live = false) {
  status.textContent = text;
  status.className = live ? 'live' : 'down';
}

/** Which of the node's two feeds have stopped: each feeds different charts. */
function nodeStatus() {
  const metrics = state.metrics ?? true;
  if (state.connected && metrics) showStatus('live', true);
  else if (state.connected) showStatus('metrics stopped');
  else showStatus(metrics ? 'events stopped' : 'node unreachable');
}

root.addEventListener('mouseover', (e) => PANES[active]?.hover?.(e.target, ui[active], root));
root.addEventListener('mouseleave', () => PANES[active]?.hover?.(root, ui[active], root));
root.addEventListener('pointerdown', (e) => {
  if (e.button === 0 && PANES[active]?.dragStart?.(e, ui[active], root)) e.preventDefault();
});
document.addEventListener('pointermove', (e) => {
  if (PANES[active]?.dragMove?.(e, ui[active], root)) render();
});
document.addEventListener('pointerup', () => PANES[active]?.dragEnd?.(ui[active]));
root.addEventListener('click', (e) => {
  const card = e.target.closest('[data-goto]');
  if (card) {
    if (card.dataset.gotoView) ui[card.dataset.goto].view = card.dataset.gotoView;
    location.hash = card.dataset.goto;
    return;
  }
  PANES[active]?.click?.(e.target, ui[active]);
  render();
});
document.addEventListener('keydown', (e) => {
  const own = e.target.closest('a, button');
  if (own || !PANES[active]?.key?.(e.key, ui[active])) return;
  e.preventDefault();
  render();
});

const source = new EventSource('stream');
source.addEventListener('snapshot', (e) => {
  state = new State(JSON.parse(e.data));
  nodeStatus();
  show();
});
for (const event of EVENTS) {
  source.addEventListener(event, (e) => {
    state.apply(event, JSON.parse(e.data));
    if (event === 'connected' || event === 'metrics') nodeStatus();
  });
}
source.onerror = () => {
  showStatus('reconnecting');
  // The browser gives up by itself after some errors, such as a proxy's 502.
  if (source.readyState === EventSource.CLOSED) setTimeout(() => location.reload(), 5000);
};

/** The button names the theme a click switches to. */
function themeLabel() {
  themeButton.textContent = document.documentElement.dataset.theme === 'light' ? 'dark' : 'light';
}
themeButton.addEventListener('click', () => {
  const light = document.documentElement.dataset.theme !== 'light';
  if (light) document.documentElement.dataset.theme = 'light';
  else delete document.documentElement.dataset.theme;
  try { localStorage.setItem('theme', light ? 'light' : 'dark'); } catch {}
  themeLabel();
  render();
});
themeLabel();
addEventListener('hashchange', show);
document.addEventListener('visibilitychange', render);
setInterval(() => {
  if (performance.now() - lastRender >= (SLOW[active] ?? TICK_MS) - TICK_MS / 2) render();
}, TICK_MS);
