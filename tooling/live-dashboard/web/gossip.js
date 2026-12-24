import * as flow from './gossip_flow.js';
import * as traffic from './gossip_traffic.js';
import { TOPICS, topicName } from './gossip_traffic.js';
import { DOT, escape, fixed, fmtBytesRate, fmtCount, fmtMs, tabs } from './view.js';

const VIEWS = ['topics', 'traffic', 'flow'];
/** Long enough to steady a rate, short enough to breathe with the slot. */
const RATE_S = 12;

export function render(state, ui, specs) {
  ui.view ??= 'topics';
  const body = ui.view === 'traffic' ? traffic.render(state, ui, specs) : ui.view === 'flow' ? flow.render(state, ui) : topics(state, ui);
  return tabs(VIEWS.map((v) => [v, v]), ui.view, 'data-view') + body;
}

function topics(state, ui) {
  ui.open ??= new Set();
  const w = state.window(RATE_S);
  const minute = state.window(60);
  const rate = (keys) => (w ? fixed(keys.reduce((sum, k) => sum + state.growth(k, w), 0) / w.secs) : DOT);
  const bytes = state.hasBytes();
  const volume = (key) => `<td class="num">${fmtBytesRate(w && state.growth(key, w) / w.secs)}</td>`;
  const rows = TOPICS.filter((t) => state.columns.has(`msgs:${t}`)).map((topic) => {
    const verdicts = state.keys(`verdict:${topic}:`).sort();
    const of = (outcome) => rate(verdicts.filter((k) => k.split(':')[2] === outcome));
    const [p50, p99] = state.node?.checks[topic] ?? [];
    const open = ui.open.has(topic);
    const reasons = open ? verdicts.map((key) => {
      const [, , outcome, reason] = key.split(':');
      return `<tr class="sub open"><td>└ ${escape(outcome)}: ${escape(reason.replaceAll('_', ' '))}</td><td class="num">${rate([key])}</td>${'<td></td>'.repeat(bytes ? 8 : 6)}<td class="num">${fmtCount(state.last.get(key))}</td></tr>`;
    }).join('') : '';
    return `<tr class="row${open ? ' open' : ''}" data-topic="${escape(topic)}">
      <td>${escape(topicName(topic))}</td><td class="num">${rate([`msgs:${topic}`])}</td>${bytes ? volume(`bytes_in:${topic}`) + volume(`bytes_out:${topic}`) : ''}
      <td class="num">${of('accept')}</td><td class="num">${of('ignore')}</td><td class="num">${of('reject')}</td>
      <td class="num">${fmtMs(state.mean('wait', topic, minute))}</td>
      <td class="num score">${fmtMs(p50)}</td><td class="num score">${fmtMs(p99)}</td>
      <td class="num">${fmtCount(state.last.get(`msgs:${topic}`))}</td></tr>${reasons}`;
  });
  return `<section><table class="dense">
    <thead><tr><th>topic</th><th class="num">rx/s</th>${bytes ? '<th class="num" title="Repeated copies included">in</th><th class="num" title="Once per peer">out</th>' : ''}<th class="num">accepted/s</th><th class="num">ignored/s</th><th class="num">rejected/s</th>
      <th class="num" title="Mean wait for a thread, last minute">wait</th>
      <th class="num" title="Median time to a verdict, last minute">check p50</th><th class="num" title="99th percentile, last minute">check p99</th>
      <th class="num" title="Since the node started">total</th></tr></thead>
    <tbody>${rows.join('')}</tbody></table></section>
    <p class="meta">rates over the last ${RATE_S} s · select a topic for its verdicts · accepted messages are relayed; the rest are dropped here</p>`;
}

export function click(target, ui) {
  const view = target.closest('[data-view]')?.dataset.view;
  if (view) {
    ui.view = view;
    return;
  }
  if (ui.view === 'traffic') return traffic.click(target, ui);
  if (ui.view === 'flow') return flow.click(target, ui);
  const topic = target.closest('[data-topic]')?.dataset.topic;
  if (topic && !ui.open.delete(topic)) ui.open.add(topic);
}
