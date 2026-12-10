"use strict";

// Hedwig admin console. Read-only: polls the JSON API next to this file and
// renders it. Every server string goes through textContent; envelopes and
// remote SMTP replies are attacker-controlled.

const POLL_MS = 5000;
const PAGE_SIZE = 50;
const HISTORY = 72; // samples kept for the sparkline (6 minutes at 5s)

const STATES = ["ready", "inflight", "deferred", "throttled"];
const STATE_LABEL = { ready: "Ready", inflight: "In flight", deferred: "Deferred", throttled: "Throttled" };
const RATES = [
  { key: "received", label: "Received", color: "var(--ready)" },
  { key: "sent", label: "Sent", color: "var(--inflight)" },
  { key: "deferred", label: "Deferred", color: "var(--deferred)" },
  { key: "bounced", label: "Bounced", color: "var(--danger)" },
];

const view = {
  state: "all",
  query: "",
  offset: 0,
  selected: null,
  paused: false,
  samples: [],
  lastOk: 0,
  timer: 0,
};

// ---- DOM helpers -----------------------------------------------------------

const $ = (id) => document.getElementById(id);

function h(tag, props, ...children) {
  const el = document.createElement(tag);
  for (const [key, value] of Object.entries(props || {})) {
    if (value == null || value === false) continue;
    if (key === "class") el.className = value;
    else if (key.startsWith("on")) el.addEventListener(key.slice(2), value);
    else el.setAttribute(key, value === true ? "" : value);
  }
  append(el, children);
  return el;
}

function append(el, children) {
  for (const child of children.flat()) {
    if (child == null || child === false) continue;
    el.append(child instanceof Node ? child : String(child));
  }
}

function svg(tag, attrs) {
  const el = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [key, value] of Object.entries(attrs)) el.setAttribute(key, value);
  return el;
}

function bar(cls, fraction) {
  const el = h("span", { class: cls });
  el.style.width = `${Math.max(0, Math.min(1, fraction)) * 100}%`;
  return el;
}

// ---- formatting ------------------------------------------------------------

const intFmt = new Intl.NumberFormat();
const fmtInt = (n) => (n == null ? "–" : intFmt.format(n));

function fmtRate(n) {
  if (n == null) return "–";
  if (n === 0) return "0";
  if (n >= 100) return intFmt.format(Math.round(n));
  return n.toFixed(n >= 10 ? 0 : 1);
}

function fmtBytes(n) {
  if (n == null) return "–";
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let i = 0;
  while (n >= 1024 && i < units.length - 1) {
    n /= 1024;
    i++;
  }
  return `${n.toFixed(i === 0 || n >= 100 ? 0 : 1)} ${units[i]}`;
}

function fmtSpan(ms) {
  const s = Math.max(0, Math.round(ms / 1000));
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m`;
  const hr = Math.floor(m / 60);
  if (hr < 48) return m % 60 ? `${hr}h ${m % 60}m` : `${hr}h`;
  return `${Math.floor(hr / 24)}d ${hr % 24}h`;
}

const fmtAge = (ms) => (ms == null ? "–" : fmtSpan(Date.now() - ms));

function fmtDue(ms) {
  if (ms == null) return "–";
  const delta = ms - Date.now();
  return delta <= 0 ? "due" : `in ${fmtSpan(delta)}`;
}

function fmtTime(ms) {
  if (ms == null) return "–";
  return new Date(ms).toLocaleString(undefined, {
    month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit",
  });
}

const shortId = (id) => `…${id.slice(-8)}`;

/** Envelope addresses are stored as sent, often in angle brackets. */
const addr = (s) => s.replace(/^<(.*)>$/, "$1");

function firstLine(s) {
  const line = s.split(/\r?\n/, 1)[0];
  return line.length > 140 ? `${line.slice(0, 140)}…` : line;
}

// ---- API -------------------------------------------------------------------

async function api(path) {
  // Resolve against origin + path: a page opened as http://user:pass@host/
  // would otherwise hand fetch() a URL with credentials, which it rejects.
  const url = new URL(path, location.origin + location.pathname);
  const res = await fetch(url, { headers: { Accept: "application/json" }, cache: "no-store" });
  if (!res.ok) {
    const err = new Error(`${res.status} ${res.statusText}`);
    err.status = res.status;
    throw err;
  }
  return res.json();
}

function messagesPath() {
  const params = new URLSearchParams({ limit: PAGE_SIZE, offset: view.offset });
  if (view.state !== "all") params.set("state", view.state);
  if (view.query) params.set("q", view.query);
  return `api/messages?${params}`;
}

async function refresh() {
  clearTimeout(view.timer);
  if (view.paused) return;
  if (document.hidden) {
    view.timer = setTimeout(refresh, POLL_MS);
    return;
  }
  try {
    const overview = await api("api/overview");
    recordSample(overview.counters);
    renderOverview(overview);
    if (overview.queue) {
      renderMessages(await api(messagesPath()));
    } else {
      renderUnsupported(overview.server.storage);
    }
    view.lastOk = Date.now();
    setLive("live");
  } catch (err) {
    setLive("error", err.message);
  }
  view.timer = setTimeout(refresh, POLL_MS);
}

function setLive(state, detail) {
  const el = $("live-status");
  el.dataset.state = state;
  $("live-text").textContent = { live: "Live", paused: "Paused", error: "Unreachable" }[state];
  const last = view.lastOk ? `Last update ${new Date(view.lastOk).toLocaleTimeString()}` : "";
  el.title = [detail, last].filter(Boolean).join("\n");
}

// ---- overview --------------------------------------------------------------

function recordSample(counters) {
  view.samples.push({ t: Date.now(), ...counters });
  if (view.samples.length > HISTORY) view.samples.shift();
}

/** Per-minute rate of `key` between two samples. */
function perMinute(a, b, key) {
  const dt = (b.t - a.t) / 60000;
  return dt > 0 ? Math.max(0, b[key] - a[key]) / dt : 0;
}

function renderOverview(o) {
  const s = o.server;
  const meta = $("server-meta");
  meta.replaceChildren();
  append(meta, [
    h("span", { class: "host" }, s.hostname),
    h("span", { class: "sep" }, "·"),
    `v${s.version}`,
    h("span", { class: "sep" }, "·"),
    `up ${fmtSpan(Date.now() - s.started_at_ms)}`,
    s.outbound ? null : [h("span", { class: "sep" }, "·"), "outbound disabled"],
  ]);

  const q = o.queue;
  for (const state of STATES) {
    $(`kpi-${state}`).textContent = q ? fmtInt(q[state]) : "–";
  }
  if (q) {
    setSub("kpi-ready-sub", q.oldest_ready_ms != null ? `oldest ${fmtAge(q.oldest_ready_ms)}` : "nothing waiting");
    setSub("kpi-inflight-sub", `${fmtInt(s.workers)} workers`);
    setSub("kpi-deferred-sub", q.oldest_deferred_ms != null ? `oldest ${fmtAge(q.oldest_deferred_ms)}` : "no retries pending",
      q.oldest_deferred_ms != null && Date.now() - q.oldest_deferred_ms > 3600_000);
    setSub("kpi-throttled-sub", "held by rate limits");
    const tabs = $("tabs").querySelectorAll("button");
    for (const tab of tabs) {
      const st = tab.dataset.state;
      const n = st === "all" ? STATES.reduce((sum, k) => sum + q[k], 0) : q[st];
      tab.querySelector(".count").textContent = fmtInt(n);
    }
  }

  renderRates();
  renderDomains(o.domains);
  renderStorage(o.storage);
}

function setSub(id, text, warn) {
  const el = $(id);
  el.textContent = text;
  el.classList.toggle("warn", Boolean(warn));
}

function renderRates() {
  const samples = view.samples;
  const last = samples[samples.length - 1];
  // Rate over roughly the last minute, or whatever history there is.
  const base = samples.find((x) => last.t - x.t <= 60_000) || samples[0];
  $("rates").replaceChildren(
    ...RATES.map(({ key, label, color }) => {
      const rate = base !== last ? perMinute(base, last, key) : null;
      const swatch = h("i");
      swatch.style.setProperty("--c", color);
      return h("div", { class: "rate" },
        h("span", { class: "rate-label" }, swatch, label),
        h("span", { class: "rate-value" }, fmtRate(rate)),
        h("span", { class: "rate-total" }, `${fmtInt(last[key])} total`),
      );
    }),
  );
  renderSpark(samples);
}

function renderSpark(samples) {
  const box = $("spark");
  if (samples.length < 3) {
    box.replaceChildren(h("div", { class: "spark-empty" }, "Collecting samples…"));
    return;
  }
  const series = RATES.slice(0, 2).map(({ key, color }) => ({
    color,
    points: samples.slice(1).map((b, i) => perMinute(samples[i], b, key)),
  }));
  const n = series[0].points.length;
  const max = Math.max(1, ...series.flatMap((s) => s.points)) * 1.15;
  const W = 300;
  const H = 72;
  const x = (i) => (n === 1 ? W : (i / (n - 1)) * W);
  const y = (v) => H - (v / max) * H;

  const root = svg("svg", { viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: "none", role: "img",
    "aria-label": "Received and sent per minute" });
  for (const f of [0.25, 0.5, 0.75]) {
    root.append(svg("line", { class: "grid-line", x1: 0, x2: W, y1: H * f, y2: H * f }));
  }
  for (const s of series) {
    const d = s.points.map((v, i) => `${i ? "L" : "M"}${x(i).toFixed(1)},${y(v).toFixed(1)}`).join("");
    const area = svg("path", { class: "area", d: `${d}L${W},${H}L0,${H}Z` });
    area.style.fill = s.color;
    const line = svg("path", { class: "line", d });
    line.style.stroke = s.color;
    root.append(area, line);
  }
  const span = fmtSpan(samples[samples.length - 1].t - samples[0].t);
  box.replaceChildren(root, h("div", { class: "spark-axis" }, h("span", null, `${span} ago`), h("span", null, "now")));
}

function renderDomains(domains) {
  const list = $("domains");
  if (!domains) {
    list.replaceChildren(h("li", { class: "empty" }, "Needs the log queue."));
    return;
  }
  if (!domains.length) {
    list.replaceChildren(h("li", { class: "empty" }, "Nothing queued."));
    return;
  }
  const total = (d) => STATES.reduce((sum, k) => sum + d[k], 0);
  const max = Math.max(...domains.map(total));
  const rows = domains.map((d) => {
    const t = total(d);
    const stack = h("span", { class: "stack" });
    for (const k of STATES) if (d[k]) stack.append(bar(k, d[k] / max));
    return h("li", { class: "domain", title: STATES.map((k) => `${STATE_LABEL[k]}: ${d[k]}`).join("\n") },
      h("span", { class: "domain-name" }, d.domain),
      h("span", { class: "domain-count" }, fmtInt(t)),
      stack,
    );
  });
  const legend = h("li", { class: "legend" }, STATES.map((k) => {
    const i = h("i");
    i.style.setProperty("--c", `var(--${k})`);
    return h("span", null, i, STATE_LABEL[k]);
  }));
  list.replaceChildren(...rows, legend);
}

function renderStorage(st) {
  const box = $("storage");
  if (!st) {
    $("storage-note").textContent = "";
    box.replaceChildren(h("p", { class: "empty" }, "Needs the log queue."));
    return;
  }
  const used = st.live_bytes + st.dead_bytes;
  $("storage-note").textContent = `${fmtBytes(st.disk_free_bytes)} free on disk`;
  const barEl = h("div", { class: "storage-bar", title: `Live ${fmtBytes(st.live_bytes)} · Reclaimable ${fmtBytes(st.dead_bytes)}` },
    used ? [bar("live", st.live_bytes / used), bar("dead", st.dead_bytes / used)] : null);
  const fact = (label, value) => h("div", null, h("dt", null, label), h("dd", null, value));
  const deadPct = used ? Math.round((st.dead_bytes / used) * 100) : 0;
  box.replaceChildren(
    barEl,
    h("dl", { class: "facts" },
      fact("Live data", fmtBytes(st.live_bytes)),
      fact("Reclaimable", `${fmtBytes(st.dead_bytes)} (${deadPct}%)`),
      fact("Sealed segments", fmtInt(st.sealed_segments)),
      fact("Tracked jobs", `${fmtInt(st.tracked_jobs)} / ${fmtInt(st.tracking_limit)}`),
    ),
    h("table", { class: "shards" },
      h("thead", null, h("tr", null, h("th", null, "Shard"), h("th", null, "Jobs"), h("th", null, "Segments"), h("th", null, "Live"), h("th", null, "Lag"))),
      h("tbody", null, st.shards.map((s) => h("tr", null,
        h("td", { class: "mono" }, String(s.shard).padStart(4, "0")),
        h("td", null, fmtInt(s.jobs)),
        h("td", null, fmtInt(s.segments)),
        h("td", null, fmtBytes(s.live_bytes)),
        h("td", { class: s.lag_bytes ? "" : "muted" }, fmtBytes(s.lag_bytes)),
      ))),
    ),
  );
}

// ---- messages --------------------------------------------------------------

function renderMessages(page) {
  const rows = $("rows");
  if (!page.items.length) {
    const text = view.query ? "No queued message matches." : view.state === "all" ? "Nothing queued." : `No ${STATE_LABEL[view.state].toLowerCase()} messages.`;
    rows.replaceChildren(h("tr", { class: "table-empty" }, h("td", { colspan: 8 }, text)));
  } else {
    rows.replaceChildren(...page.items.map(messageRow));
  }
  const from = page.total ? view.offset + 1 : 0;
  const to = view.offset + page.items.length;
  $("pager-text").textContent = `${fmtInt(from)}–${fmtInt(to)} of ${fmtInt(page.total)}`;
  $("prev").disabled = view.offset === 0;
  $("next").disabled = to >= page.total;
}

function messageRow(m) {
  const recipients = (m.pending || m.recipients || []).map(addr);
  const tr = h("tr", { tabindex: 0, class: m.id === view.selected ? "selected" : null, "data-id": m.id },
    h("td", { class: "id", title: m.id }, shortId(m.id)),
    h("td", { class: "addr", title: m.sender ?? "" }, m.sender != null ? addr(m.sender) || "<>" : h("span", { class: "muted" }, "–")),
    h("td", { class: "addr", title: recipients.join("\n") },
      recipients[0] ?? h("span", { class: "muted" }, "–"),
      recipients.length > 1 ? h("span", { class: "more" }, `+${recipients.length - 1}`) : null),
    h("td", null, h("span", { class: `pill ${m.state}` }, STATE_LABEL[m.state])),
    h("td", { class: "num" }, fmtInt(m.attempts)),
    h("td", { class: "num" }, fmtAge(m.enqueued_ms)),
    h("td", { class: "num" }, m.next_attempt_ms != null ? fmtDue(m.next_attempt_ms) : h("span", { class: "muted" }, "–")),
    h("td", { class: "err", title: m.last_error ?? "" }, m.last_error ? firstLine(m.last_error) : h("span", { class: "muted" }, "–")),
  );
  const open = () => openMessage(m.id);
  tr.addEventListener("click", open);
  tr.addEventListener("keydown", (e) => {
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      open();
    }
  });
  return tr;
}

function renderUnsupported(storage) {
  $("rows").replaceChildren(h("tr", { class: "table-empty" },
    h("td", { colspan: 8 }, `Message browsing needs storage_type = "log" (this server uses "${storage}").`)));
  $("pager-text").textContent = "";
  $("prev").disabled = true;
  $("next").disabled = true;
}

// ---- detail drawer ---------------------------------------------------------

let lastFocus = null;

async function openMessage(id) {
  view.selected = id;
  for (const tr of $("rows").querySelectorAll("tr[data-id]")) {
    tr.classList.toggle("selected", tr.dataset.id === id);
  }
  const drawer = $("drawer");
  if (!drawer.classList.contains("open")) lastFocus = document.activeElement;
  drawer.classList.add("open");
  drawer.setAttribute("aria-hidden", "false");
  $("drawer-close").focus();
  $("drawer-body").replaceChildren(h("p", { class: "empty" }, "Loading…"));
  try {
    const m = await api(`api/messages/${encodeURIComponent(id)}`);
    if (view.selected === id) renderDetail(m);
  } catch (err) {
    if (view.selected !== id) return;
    $("drawer-body").replaceChildren(h("p", { class: "notice" },
      err.status === 404 ? "No longer queued. It was delivered or bounced after this list loaded." : `Could not load message: ${err.message}`));
  }
}

function closeDrawer() {
  view.selected = null;
  const drawer = $("drawer");
  drawer.classList.remove("open");
  drawer.setAttribute("aria-hidden", "true");
  for (const tr of $("rows").querySelectorAll("tr.selected")) tr.classList.remove("selected");
  if (lastFocus) lastFocus.focus();
}

function renderDetail(m) {
  const kv = (label, value, hint) => h("div", null, h("dt", null, label), h("dd", null, value, hint ? h("div", { class: "hint" }, hint) : null));
  const section = (title, ...body) => h("section", { class: "section" }, h("h3", null, title), ...body);

  const copy = h("button", { type: "button", class: "btn", onclick: async () => {
    try {
      await navigator.clipboard.writeText(m.id);
      copy.textContent = "Copied";
    } catch {
      copy.textContent = "Copy failed";
    }
    setTimeout(() => { copy.textContent = "Copy ID"; }, 1500);
  } }, "Copy ID");

  const pending = new Set(m.pending || m.recipients || []);
  const recipients = m.recipients || m.pending || [];

  const loc = m.location;
  const locField = (label, value) => [h("dt", null, label), h("dd", null, value)];

  $("drawer-body").replaceChildren(
    h("div", { class: "detail-id" }, h("span", { class: `pill ${m.state}` }, STATE_LABEL[m.state]), h("code", null, m.id)),
    h("dl", { class: "kv" },
      kv("Queued", fmtTime(m.enqueued_ms), `${fmtAge(m.enqueued_ms)} ago`),
      kv("Next attempt", m.next_attempt_ms != null ? fmtTime(m.next_attempt_ms) : "–", m.next_attempt_ms != null ? fmtDue(m.next_attempt_ms) : null),
      kv("Attempts", fmtInt(m.attempts)),
      kv("Size", fmtBytes(m.size_bytes)),
    ),
    section("From", h("code", null, m.sender != null ? addr(m.sender) || "<> (null sender)" : "–")),
    section(`Recipients · ${fmtInt(pending.size)} of ${fmtInt(recipients.length)} pending`,
      h("ul", { class: "rcpts" }, recipients.map((r) => {
        const isPending = pending.has(r);
        return h("li", { class: isPending ? "" : "done" }, addr(r),
          h("span", { class: `tag ${isPending ? "pending" : ""}` }, isPending ? "pending" : "accepted"));
      })),
    ),
    m.last_error ? section("Last error", h("pre", { class: "error" }, m.last_error)) : null,
    section("Spool location",
      h("dl", { class: "location" },
        locField("Shard", loc.shard), locField("Segment", loc.segment), locField("Offset", fmtInt(loc.offset)),
        locField("Length", fmtInt(loc.length)), locField("Generation", loc.generation)),
    ),
    h("div", null, copy),
  );
}

// ---- wiring ----------------------------------------------------------------

function selectTab(state) {
  view.state = state;
  view.offset = 0;
  for (const tab of $("tabs").querySelectorAll("button")) {
    tab.setAttribute("aria-selected", String(tab.dataset.state === state));
  }
  refresh();
}

let searchTimer = 0;

document.addEventListener("DOMContentLoaded", () => {
  $("tabs").addEventListener("click", (e) => {
    const tab = e.target.closest("button[data-state]");
    if (tab) selectTab(tab.dataset.state);
  });
  $("search").addEventListener("input", (e) => {
    clearTimeout(searchTimer);
    searchTimer = setTimeout(() => {
      view.query = e.target.value.trim();
      view.offset = 0;
      refresh();
    }, 250);
  });
  $("prev").addEventListener("click", () => {
    view.offset = Math.max(0, view.offset - PAGE_SIZE);
    refresh();
  });
  $("next").addEventListener("click", () => {
    view.offset += PAGE_SIZE;
    refresh();
  });
  $("pause").addEventListener("click", () => {
    view.paused = !view.paused;
    $("pause").textContent = view.paused ? "Resume" : "Pause";
    if (view.paused) {
      clearTimeout(view.timer);
      setLive("paused");
    } else {
      refresh();
    }
  });
  $("drawer-close").addEventListener("click", closeDrawer);
  $("drawer-scrim").addEventListener("click", closeDrawer);
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && view.selected) closeDrawer();
    if (e.key === "/" && document.activeElement !== $("search")) {
      e.preventDefault();
      $("search").focus();
    }
  });
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden && !view.paused) refresh();
  });
  refresh();
});
