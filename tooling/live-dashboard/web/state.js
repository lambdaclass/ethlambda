// Everything streamed from the collector, and what the panes work out of it.

const SLOTS_CAP = 300;
const PAIRS_CAP = 1800;
/** Counter history kept, seconds: the detail charts' x axis. */
const HISTORY_S = 300;
const VOTE_BINS_CAP = 150;
/** Seconds of Silver's data flow kept. */
const SILVER_CAP = 300;
export const BIN_S = 0.1;
/** Rates "now" are over this long, as Silver's 1 s buckets. */
const NOW_S = 1;

export class State {
  constructor(snapshot) {
    const { meta, slots, base, samples, votes, latest, now } = snapshot;
    Object.assign(this, { meta, slots, votes, delay: 0, pairs: [], ...latest });
    /** Puts this browser's clock on the collector's. */
    this.ahead = now - Date.now() / 1000;
    /** Silver's last seconds, oldest first; `silver` is the newest, null while its feed is down. */
    this.silverSeconds = this.silver ? [this.silver] : [];
    this.ts = [];
    this.columns = new Map();
    this.last = new Map(Object.entries(base));
    for (const sample of samples) this.addSample(sample);
  }

  apply(event, data) {
    if (event === 'sample') this.addSample(data);
    else if (event === 'votes') this.addVotes(data);
    else if (event === 'slot') this.addSlot(data);
    else if (event === 'silver') {
      this.silver = data;
      if (data) this.silverSeconds = [...this.silverSeconds, data].slice(-SILVER_CAP);
    } else if (event === 'pairs') {
      // Only the newest are sent again.
      const bySlot = new Map([...this.pairs, ...data].map((p) => [p[0], p]));
      this.pairs = [...bySlot.values()].sort((a, b) => a[0] - b[0]).slice(-PAIRS_CAP);
    } else this[event] = data;
  }

  addSlot(slot) {
    const at = this.slots.findIndex((s) => s.root === slot.root);
    if (at >= 0) this.slots[at] = slot;
    else this.slots.push(slot);
    if (this.slots.length > SLOTS_CAP) this.slots.shift();
  }

  addVotes({ side, bins, block }) {
    const votes = this.votes[side];
    votes.bins.push(...bins);
    votes.bins.splice(0, votes.bins.length - VOTE_BINS_CAP);
    votes.block = block ?? votes.block;
  }

  /** A sample carries only the counters that moved; the rest keep their value. */
  addSample({ t, v }) {
    for (const [key, value] of Object.entries(v)) this.last.set(key, value);
    for (const [key, value] of this.last) {
      let column = this.columns.get(key);
      // A counter appears with its first event, so it stood at zero until then.
      if (!column) this.columns.set(key, (column = new Array(this.ts.length).fill(0)));
      column.push(value);
    }
    this.ts.push(t);
    if (t - this.ts[0] < HISTORY_S * 1.2) return;
    const cut = this.ts.findIndex((at) => t - at < HISTORY_S);
    this.ts.splice(0, cut);
    for (const column of this.columns.values()) column.splice(0, cut);
  }

  now() {
    return Date.now() / 1000 + this.ahead;
  }

  /** Keys of the relayed counters under `prefix`, e.g. every `verdict:…`. */
  keys(prefix) {
    return [...this.columns.keys()].filter((key) => key.startsWith(prefix));
  }

  /** Whether the node counts gossip in bytes; every build counts messages. */
  hasBytes() {
    return this.keys('bytes_in:').length > 0;
  }

  /** Index of the first sample no older than `t`. */
  indexAt(t) {
    let i = this.ts.length;
    while (i > 0 && this.ts[i - 1] >= t) i--;
    return i;
  }

  /** The samples the last `secs` seconds run between, and the exact length. */
  window(secs) {
    const last = this.ts.length - 1;
    if (last < 1) return null;
    const first = Math.min(this.indexAt(this.ts[last] - secs), last - 1);
    return { first, last, secs: this.ts[last] - this.ts[first] };
  }

  growth(key, w) {
    const column = this.columns.get(key);
    if (!w || !column) return 0;
    // A restarted node counts from zero again.
    return Math.max(0, column[w.last] - column[w.first]);
  }

  /** Per second, over the last second. */
  rate(key) {
    const w = this.window(NOW_S);
    return w ? this.growth(key, w) / w.secs : null;
  }

  /** Mean ms of the work timed by `<name>_s` / `<name>_n` in a window. */
  mean(name, label, w = this.window(NOW_S)) {
    const [s, n] = timer(name, label).map((key) => this.growth(key, w));
    return n > 0 ? (s / n) * 1000 : null;
  }

  /** `[times, growth per second]` in 1 s buckets, over everything kept. */
  buckets(keys) {
    const columns = keys.map((k) => this.columns.get(k)).filter(Boolean);
    const [xs, ys] = [[], []];
    let from = 0;
    for (let i = 1; i < this.ts.length; i++) {
      if (this.ts[i] - this.ts[from] < 0.95) continue;
      const grown = columns.reduce((sum, c) => sum + Math.max(0, c[i] - c[from]), 0);
      xs.push(this.ts[i]);
      ys.push(grown / (this.ts[i] - this.ts[from]));
      from = i;
    }
    return [xs, ys];
  }

  /** Mean ms per 1 s bucket; null where nothing was timed. */
  meanBuckets(name, label) {
    const [s, n] = timer(name, label).map((key) => this.buckets([key])[1]);
    return s.map((v, i) => (n[i] > 0 ? (v / n[i]) * 1000 : null));
  }

  /** The current slot and its 100 ms bins so far. */
  slotWindow() {
    const slotS = this.meta.slot_ms / 1000;
    const nowS = this.now();
    const slot = Math.floor((nowS - this.meta.genesis_time) / slotS);
    const startS = this.meta.genesis_time + slot * slotS;
    const bins = Math.min(Math.floor((nowS - startS) / BIN_S) + 1, Math.round(slotS / BIN_S));
    const xs = Array.from({ length: bins }, (_, i) => Math.round(i * BIN_S * 10) / 10);
    return { slot, slotS, startS, bins, xs };
  }

  /** Growth of the summed counters per bin of slot window `w`. Samples do not
   *  fall on bin edges, so each step is spread over the bins it overlaps. A
   *  bin no step reaches is null. */
  binned(keys, w) {
    const ys = new Array(w.bins).fill(null);
    const columns = keys.map((k) => this.columns.get(k)).filter(Boolean);
    for (let i = Math.max(1, this.indexAt(w.startS)); i < this.ts.length; i++) {
      const from = this.ts[i - 1] - w.startS;
      const to = this.ts[i] - w.startS;
      const grown = columns.reduce((sum, c) => sum + Math.max(0, c[i] - c[i - 1]), 0);
      const last = Math.min(Math.floor(to / BIN_S), w.bins - 1);
      for (let bin = Math.max(Math.floor(from / BIN_S), 0); bin <= last; bin++) {
        const overlap = Math.min(to, (bin + 1) * BIN_S) - Math.max(from, bin * BIN_S);
        if (overlap > 0) ys[bin] = (ys[bin] ?? 0) + (grown * overlap) / (to - from);
      }
    }
    return ys;
  }

  /** Attestations client `side` announced, per bin of slot window `w`. */
  votesBinned(side, w) {
    const ys = new Array(w.bins).fill(null);
    const start = Math.round(w.startS / BIN_S);
    for (const [at, count] of this.votes[side].bins) {
      if (at >= start && at - start < w.bins) ys[at - start] = count;
    }
    return ys;
  }

  /** Seconds into slot window `w` of client `side`'s block, if it came. */
  voteBlockX(side, w) {
    const at = this.votes[side].block;
    return at !== null && at >= w.startS ? at - w.startS : null;
  }

  /** The clients drawn side by side; just the node without a comparison. */
  clients() {
    return this.meta.compare?.clients ?? [this.meta.node];
  }

  /** What to take off a slot's event times to put them on the node's clock. */
  delayOf(slot) {
    return slot.delay ?? this.delay;
  }
}

const timer = (name, label) => ['s', 'n'].map((part) => `${name}_${part}${label ? `:${label}` : ''}`);
