// Adapted from gattaca-com/silver, MIT, see LICENSE-silver.
// Tile layout and drawing of the Data flow pane.

import { escape } from './view.js';

export const W = 760;
export const H = 460;
export const NODE_W = 130;
export const NODE_H = 66;
/** Room left of the canvas for the p2p arrows into and out of Network. */
export const P2P_MARGIN = 100;
export const COLOUR_STEPS = 10;
const WIDTH_MIN = 1.5;
export const WIDTH_MAX = 10;
const LANE_GAP = 16;
/** Spacing at the midpoint between the lines of a split trunk. */
const SPLIT_GAP = 12;
const TRUNK_HIT = 12;
/** A box whose centre sits within this of a pair's line pushes its lanes to
 *  the other side. */
const NEAR_BOX = 220;

/** Where one diagram's tiles stand. `tiles`: name → `{ label, x, y, about }`.
 *  Dragged ones are kept per browser under `key`, versioned with the default
 *  places, so a layout saved against older ones is not applied over newer. */
export class Layout {
  constructor(key, tiles) {
    this.key = key;
    this.tiles = tiles;
    this.defaults = this.places();
    let saved = null;
    try {
      saved = JSON.parse(localStorage.getItem(key) ?? 'null');
    } catch {}
    for (const [name, p] of Object.entries(saved ?? {})) {
      if (tiles[name] && Number.isFinite(p?.x) && Number.isFinite(p?.y)) this.move(name, p.x, p.y);
    }
  }

  places() {
    return Object.fromEntries(Object.entries(this.tiles).map(([name, t]) => [name, { x: t.x, y: t.y }]));
  }

  isDefault() {
    return Object.entries(this.defaults).every(([name, p]) => this.tiles[name].x === p.x && this.tiles[name].y === p.y);
  }

  /** Centre of `name`, kept inside the diagram. */
  move(name, x, y) {
    this.tiles[name].x = Math.round(Math.min(W - NODE_W / 2, Math.max(NODE_W / 2, x)));
    this.tiles[name].y = Math.round(Math.min(H - NODE_H / 2, Math.max(NODE_H / 2, y)));
  }

  /** Storage may be unavailable, and then the layout lives only until reload. */
  save() {
    try {
      localStorage.setItem(this.key, JSON.stringify(this.places()));
    } catch {}
  }

  reset() {
    for (const [name, p] of Object.entries(this.defaults)) this.move(name, p.x, p.y);
    try {
      localStorage.removeItem(this.key);
    } catch {}
  }
}

/** Log-scaled stroke width: `floor` → WIDTH_MIN, `decades` above it → WIDTH_MAX. */
export function logWidth(value, floor, decades) {
  if (!(value > 0)) return WIDTH_MIN;
  const d = Math.log10(Math.max(1, value / floor));
  return Math.min(WIDTH_MAX, WIDTH_MIN + ((WIDTH_MAX - WIDTH_MIN) * d) / decades);
}

/** Widths span 1/s … 100k/s. */
export const rateWidth = (rate) => logWidth(rate, 1, 5);

/** Colour step of a handler's time, on a log scale: 100 ns → 0 … 300 ms → 9. */
export function handlerStep(ms) {
  if (!(ms > 0)) return 0;
  return Math.max(0, Math.min(COLOUR_STEPS - 1, Math.round(((COLOUR_STEPS - 1) * Math.log10(ms / 1e-4)) / 6.5)));
}

/** Where the segment from the box centre towards (tx, ty) leaves the box. */
function border(node, tx, ty) {
  const dx = tx - node.x;
  const dy = ty - node.y;
  const sx = dx === 0 ? Infinity : NODE_W / 2 / Math.abs(dx);
  const sy = dy === 0 ? Infinity : NODE_H / 2 / Math.abs(dy);
  const s = Math.min(sx, sy);
  return { x: node.x + dx * s, y: node.y + dy * s };
}

/** Quadratic curve between two points, bowed perpendicular by `bow`. */
function curve(a, b, bow) {
  const mx = (a.x + b.x) / 2;
  const my = (a.y + b.y) / 2;
  const len = Math.hypot(b.x - a.x, b.y - a.y) || 1;
  const cx = mx - ((b.y - a.y) / len) * bow;
  const cy = my + ((b.x - a.x) / len) * bow;
  const at = (t) => ({
    x: (1 - t) ** 2 * a.x + 2 * (1 - t) * t * cx + t ** 2 * b.x,
    y: (1 - t) ** 2 * a.y + 2 * (1 - t) * t * cy + t ** 2 * b.y,
  });
  return {
    d: `M${a.x.toFixed(1)},${a.y.toFixed(1)} Q${cx.toFixed(1)},${cy.toFixed(1)} ${b.x.toFixed(1)},${b.y.toFixed(1)}`,
    mid: at(0.5),
    at,
  };
}

const SPOT_R_MIN = 3;
/** % of orange in an idle line's colour mix with the panel. */
const TRUNK_HEAT_MIN = 25;
const SPOT_R_MAX = 8;

/** Spot radius for a stroke width from `logWidth`, on the same log scale. */
export function spotRadius(width) {
  return SPOT_R_MIN + ((SPOT_R_MAX - SPOT_R_MIN) * (width - WIDTH_MIN)) / (WIDTH_MAX - WIDTH_MIN);
}

/** One line per direction between two tiles, as wide as `width(total)` of
 *  its items' rates, with one spot per item spaced evenly in list order, so a
 *  spot keeps its place as traffic comes and goes. An item is `{ fromName,
 *  toName, rate, counted, fill, r, hollow, show, mark, attrs, title, label,
 *  pinned }`:
 *  `counted` adds its rate to the line, `fill` is the spot's class, `show`
 *  the hovered item's labels, `mark`
 *  (`selected` / `related`) also marks its line, `attrs` carries its selection
 *  and hover keys. Spots keep
 *  their order in the markup, so a redraw in place never swaps two.
 *  Hovering a trunk splits it: each item gets its own line in its spot's
 *  colour, selectable like its spot, and its spot and label move onto it.
 *  `split` is the hovered trunk's key, so a re-render keeps it split. */
export function drawTrunks(tiles, items, width, split) {
  const trunks = new Map();
  for (const it of items) {
    const k = `${it.fromName}>${it.toName}`;
    let t = trunks.get(k);
    if (!t) trunks.set(k, (t = { fromName: it.fromName, toName: it.toName, items: [], total: 0, mark: '' }));
    t.items.push(it);
    if (it.counted) t.total += it.rate ?? 0;
    if (it.mark === 'selected' || (it.mark && !t.mark)) t.mark = it.mark;
  }
  const list = [...trunks.values()];
  const bows = laneBows(tiles, list);
  const lines = [];
  const spots = [];
  const labels = [];
  list.forEach((t, i) => {
    const from = tiles[t.fromName];
    const to = tiles[t.toName];
    const a = border(from, to.x, to.y);
    const b = border(to, from.x, from.y);
    const { d, at } = curve(a, b, bows[i]);
    const busy = t.total > 0;
    const w = busy ? width(t.total) : WIDTH_MIN;
    const mark = t.mark ? ` ${t.mark}` : '';
    const key = escape(`${t.fromName}>${t.toName}`);
    const cls = `${t.fromName}>${t.toName}` === split ? ' split' : '';
    const n = t.items.length;
    // Orange strength follows traffic on the width's scale; idle is faintest.
    const heat = Math.round(TRUNK_HEAT_MIN + ((100 - TRUNK_HEAT_MIN) * (w - WIDTH_MIN)) / (WIDTH_MAX - WIDTH_MIN));
    lines.push(`<path class="trunk${mark}${cls}" data-trunk="${key}" d="${d}" stroke-width="${w.toFixed(1)}" style="--heat:${heat}%" marker-end="url(#ah-trunk)"/>`);
    lines.push(`<path class="trunk-hit${cls}" data-trunk="${key}" d="${d}" style="--fan:${((n - 1) * SPLIT_GAP + TRUNK_HIT).toFixed(0)}px"/>`);
    t.items.forEach((it, k) => {
      const tk = (k + 1) / (n + 1);
      const p = at(tk);
      const [x, y] = [p.x.toFixed(1), p.y.toFixed(1)];
      // A quadratic's midpoint moves half its bow, so double the gap.
      const own = curve(a, b, bows[i] + (k - (n - 1) / 2) * SPLIT_GAP * 2);
      const q = own.at(tk);
      const shift = `--sx:${(q.x - p.x).toFixed(1)}px;--sy:${(q.y - p.y).toFixed(1)}px`;
      const step = it.fill.slice('qf'.length);
      const ownW = it.counted && it.rate > 0 ? width(it.rate) : WIDTH_MIN;
      const dash = it.hollow ? ' hollow' : '';
      const ownMark = it.mark ? ` ${it.mark}` : '';
      lines.push(`<path class="subline q${step}${dash}${ownMark}${cls}" data-trunk="${key}" d="${own.d}" stroke-width="${ownW.toFixed(1)}" marker-end="url(#ah-${step.replace(/^-/, '')})"/>`);
      lines.push(`<path class="subline-hit${cls}" ${it.attrs} data-trunk="${key}" d="${own.d}"><title>${escape(it.title)}</title></path>`);
      const fill = it.hollow ? `spot hollow ${it.fill}` : `spot ${it.fill}`;
      const show = it.show ? ' show' : '';
      const group = `<g class="edge${show}${it.mark ? ` ${it.mark}` : ''}${cls}" ${it.attrs} data-trunk="${key}" style="${shift}"><title>${escape(it.title)}</title>
        <circle class="hit" cx="${x}" cy="${y}" r="${(it.r + 3).toFixed(1)}"/>
        <circle class="${fill}" cx="${x}" cy="${y}" r="${it.r.toFixed(1)}"/></g>`;
      spots.push(group);
      const pinned = it.pinned ? ' sel' : '';
      labels.push(`<text class="elabel${show}${pinned}${cls}" ${it.attrs} data-trunk="${key}" style="${shift}" x="${x}" y="${(p.y - SPOT_R_MAX - 4).toFixed(1)}">${escape(it.label)}</text>`);
    });
  });
  return { paths: lines.join('') + spots.join(''), labels: labels.join('') };
}

/** Side of the sorted pair's line A→B, as the sign of the bow `curve` bends
 *  towards, that faces away from the nearest third box beside the line; 0
 *  when no box is near, so the lanes fan out around the straight line. */
function laneSide(tiles, aName, bName) {
  const a = tiles[aName];
  const b = tiles[bName];
  const dx = b.x - a.x;
  const dy = b.y - a.y;
  const len = Math.hypot(dx, dy);
  let nearest = null;
  for (const [name, c] of Object.entries(tiles)) {
    if (name === aName || name === bName) continue;
    const along = ((c.x - a.x) * dx + (c.y - a.y) * dy) / (len * len);
    const across = ((c.x - a.x) * -dy + (c.y - a.y) * dx) / len;
    if (along < 0.15 || along > 0.85 || Math.abs(across) > NEAR_BOX) continue;
    if (!nearest || Math.abs(across) < Math.abs(nearest)) nearest = across;
  }
  return nearest === null ? 0 : -Math.sign(nearest);
}

/** Bow per edge, `{ fromName, toName }`, so parallel edges between one tile
 *  pair fan apart. Assigned in list order: a fixed order keeps each edge in
 *  its lane as its traffic comes and goes. */
function laneBows(tiles, edges) {
  const pairKey = (e) => (e.fromName < e.toName ? `${e.fromName}|${e.toName}` : `${e.toName}|${e.fromName}`);
  const lanes = new Map();
  for (const e of edges) lanes.set(pairKey(e), (lanes.get(pairKey(e)) ?? 0) + 1);
  const seen = new Map();
  return edges.map((e) => {
    const k = pairKey(e);
    const n = lanes.get(k);
    const i = seen.get(k) ?? 0;
    seen.set(k, i + 1);
    // A quadratic's midpoint sits at half the control offset, so double it
    // to put parallel lanes (and their labels) LANE_GAP apart there.
    // Bow is measured against the pair's sorted direction, so lanes running
    // opposite ways fan out instead of mirroring onto each other.
    const [lo, hi] = e.fromName < e.toName ? [e.fromName, e.toName] : [e.toName, e.fromName];
    const side = laneSide(tiles, lo, hi);
    const lane = side === 0 ? i - (n - 1) / 2 : side * i;
    return lane * LANE_GAP * 2 * (e.fromName < e.toName ? 1 : -1);
  });
}

/** Arrowhead of a selected line; markers do not inherit their line's colour. */
export const SEL_MARKER = 'sel';

export function markers() {
  const steps = [...Array(COLOUR_STEPS).keys()].map((s) => [s, `qf${s}`]);
  return [...steps, ['idle', 'qf-idle'], ['trunk', 'qf-trunk'], [SEL_MARKER, 'qf-sel']]
    .map(
      ([id, cls]) =>
        `<marker id="ah-${id}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="5" markerHeight="5" markerUnits="userSpaceOnUse" orient="auto-start-reverse" style="overflow:visible"><path class="${cls}" d="M0,0 L10,5 L0,10 z" transform="scale(1.4)"/></marker>`,
    )
    .join('');
}

/** Tiles shaded by busy %. `notes`: tile → `{ busy, line, title }`. */
export function drawNodes(tiles, notes) {
  return Object.entries(tiles)
    .map(([name, t]) => {
      const { busy = 0, line = '', title = '' } = notes[name] ?? {};
      return `<g class="node" data-tile="${name}" transform="translate(${t.x - NODE_W / 2},${t.y - NODE_H / 2})">
        <title>${escape(`${t.about}\n${title}`)}</title>
        <rect width="${NODE_W}" height="${NODE_H}" rx="6" style="--busy:${Math.round(Math.min(1, busy) * 100)}%"/>
        <text class="nlabel" x="${NODE_W / 2}" y="26">${escape(t.label)}</text>
        <text class="ndetail" x="${NODE_W / 2}" y="46">${escape(line)}</text>
      </g>`;
    })
    .join('');
}

export function colourRamp() {
  return [...Array(COLOUR_STEPS).keys()].map((s) => `<i class="qb${s}"></i>`).join('');
}

export function widthSwatch(width, label) {
  return `<span><svg width="36" height="12"><line x1="2" y1="6" x2="34" y2="6" class="trunk" style="--heat:100%" stroke-width="${width}"/></svg>${label}</span>`;
}

export function detailPanel(title, body) {
  const close = '<button class="close" data-close-detail title="close">×</button>';
  return `<div class="flow-detail"><h3>${title}${close}</h3>${body}</div>`;
}

export function chartSlot(key, name) {
  return `<div><p class="meta">${name}</p><div class="chart" data-chart="${key}"></div></div>`;
}

export const NO_BUCKETS = '<p class="empty">no completed buckets yet</p>';

const P2P_OFFSET = 12;

/** Wire traffic enters and leaves tile `net` through its left edge. `arrows`:
 *  `{ dir, id, label, title, rate, value }` for `recv` and `sent`. */
function drawP2p(net, arrows, selected) {
  const edge = net.x - NODE_W / 2 - 2;
  const far = -P2P_MARGIN + 10;
  return arrows.map(({ dir, id, label, title, rate, value }) => {
    const [y, from, to, labelY, valueY] = dir === 'recv'
      ? [net.y - P2P_OFFSET, far, edge, net.y - P2P_OFFSET - 22, net.y - P2P_OFFSET - 8]
      : [net.y + P2P_OFFSET, edge, far, net.y + P2P_OFFSET + 32, net.y + P2P_OFFSET + 18];
    const sel = id === selected;
    const d = `M${from},${y} L${to},${y}`;
    return `<g class="p2p${sel ? ' selected' : ''}" data-q="${id}"><title>${escape(title)}</title>
      <path class="hit" d="${d}"/>
      <path class="${rate > 0 ? 'q5' : 'q-idle'}" d="${d}" stroke-width="3" marker-end="url(#ah-${sel ? SEL_MARKER : rate > 0 ? 5 : 'idle'})"/>
      <text class="plabel" x="${(far + edge) / 2}" y="${labelY}">${escape(label)}</text>
      <text class="plabel" x="${(far + edge) / 2}" y="${valueY}">${value}</text></g>`;
  }).join('');
}

/** One whole diagram, from what `drawTrunks` gave and the tiles' notes. */
export function svg({ flow, tiles, net, paths, labels, arrows, notes, selected }) {
  return `<svg class="${selected ? 'has-sel' : ''}" data-flow="${flow}" viewBox="${-P2P_MARGIN} 0 ${W + P2P_MARGIN} ${H}" role="img" aria-label="Messages between the parts of the node">
    <defs>${markers()}</defs>${paths}${drawP2p(tiles[net], arrows, selected)}${drawNodes(tiles, notes)}${labels}</svg>`;
}
