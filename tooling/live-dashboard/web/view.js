// Formatting, and the in-place redraw every pane goes through.

const ESCAPES = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
export const escape = (s) => String(s).replace(/[&<>"']/g, (c) => ESCAPES[c]);

export const DOT = '·';
const none = (v) => v === null || v === undefined || Number.isNaN(v);

export const int = (v) => (none(v) ? DOT : String(Math.round(v)));
export const fixed = (v, digits = 1) => (none(v) ? DOT : v.toFixed(digits));

export function fmtCount(v) {
  if (none(v)) return DOT;
  if (v >= 1e6) return `${(v / 1e6).toFixed(2)}M`;
  if (v >= 1e4) return `${(v / 1e3).toFixed(1)}k`;
  return String(Math.round(v));
}

export function fmtRate(v) {
  if (none(v)) return DOT;
  if (v >= 1e3) return `${(v / 1e3).toFixed(1)}k/s`;
  return v > 0 && v < 9.95 ? `${v.toFixed(1)}/s` : `${Math.round(v)}/s`;
}

/** Milliseconds in the unit that suits them. */
export function fmtMs(ms) {
  if (none(ms)) return DOT;
  const v = Math.abs(ms);
  if (v >= 1000) return `${(ms / 1000).toFixed(3)}s`;
  if (v >= 100) return `${ms.toFixed(1)}ms`;
  if (v >= 1) return `${ms.toFixed(2)}ms`;
  if (v >= 0.001 || v === 0) return `${(ms * 1000).toFixed(v < 0.01 ? 1 : 0)}µs`;
  return `${(ms * 1e6).toFixed(0)}ns`;
}

export function fmtBytes(v) {
  if (none(v)) return DOT;
  if (v >= 1e9) return `${(v / 1e9).toFixed(2)} GB`;
  if (v >= 1e6) return `${(v / 1e6).toFixed(1)} MB`;
  return `${(v / 1e3).toFixed(v > 0 && v < 1e4 ? 1 : 0)} kB`;
}

export const fmtBytesRate = (v) => (none(v) ? DOT : `${fmtBytes(v)}/s`);

export const fmtGb = (v) => (none(v) ? DOT : `${(v / 1e9).toFixed(v < 1e10 ? 2 : 0)} GB`);

export function fmtSecs(secs) {
  if (none(secs)) return DOT;
  const s = Math.max(0, Math.floor(secs));
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m${s % 60}s`;
  return `${Math.floor(s / 3600)}h${Math.floor((s % 3600) / 60)}m`;
}

/** Nearest rank; null when empty. */
export function percentile(values, p) {
  if (!values.length) return null;
  const sorted = [...values].sort((a, b) => a - b);
  return sorted[Math.max(0, Math.ceil((p / 100) * sorted.length) - 1)];
}

export const colour = (i) => `var(--series-${i + 1})`;

export function tabs(names, active, attr) {
  const buttons = names.map(([key, label]) =>
    `<button type="button" class="${key === active ? 'active' : ''}" aria-pressed="${key === active}" ${attr}="${escape(key)}">${escape(label)}</button>`);
  return `<div class="subtabs">${buttons.join('')}</div>`;
}

/** Makes `root` hold `html`, touching only what differs. A redraw several
 *  times a second then keeps hover, tooltips, focus and clicks under way, and
 *  lets CSS glide between values. A chart's own nodes are left alone. */
export function patch(root, html) {
  const next = document.createElement('template');
  next.innerHTML = html;
  children(root, next.content);
}

function children(from, to) {
  const want = [...to.childNodes];
  const have = [...from.childNodes];
  want.forEach((node, i) => {
    const old = have[i];
    if (!old) from.append(node);
    else if (old.nodeType !== node.nodeType || old.nodeName !== node.nodeName) old.replaceWith(node);
    else if (node.nodeType !== Node.ELEMENT_NODE) {
      if (old.data !== node.data) old.data = node.data;
    } else {
      attributes(old, node);
      if (!node.hasAttribute('data-chart')) children(old, node);
    }
  });
  for (const extra of have.slice(want.length)) extra.remove();
}

function attributes(old, node) {
  for (const { name, value } of node.attributes) {
    if (old.getAttribute(name) !== value) old.setAttribute(name, value);
  }
  for (const { name } of [...old.attributes]) {
    if (!node.hasAttribute(name)) old.removeAttribute(name);
  }
}
