/* CodeGuardian AI - single-page UI over the orchestrator API.
 * Security: every value from the API (which includes untrusted repository content) is inserted as text
 * via h()/s(); innerHTML is never used with data. The HTML report is shown in a sandboxed iframe
 * (no scripts, no same-origin). The API key lives in sessionStorage only.
 * Charts: severity uses a validated single-hue ordinal ramp (CSS vars --sev-*), single-series bars use
 * --series-1; every chart has a legend (multi-series), hover/focus tooltips and a data-table view. */
"use strict";

const SEVERITIES = ["critical", "major", "minor", "info"];
const CATEGORIES = ["vulnerability", "bug", "error", "code_smell"];
const KEY_STORE = "cg.apiKey";
const POLL_MS = 5000;
const state = {
  scans: [], loaded: false, route: { name: "dashboard" }, current: null, report: null, reportFor: null,
  reports: new Map(), tab: "findings", open: new Set(), filters: { sev: "", cat: "", q: "" },
  listFilters: { status: "", mode: "", q: "" }, pollTimer: null, listSig: "", refreshTable: null,
};

/* ================= helpers ================= */
function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  setAttrs(el, attrs);
  append(el, kids);
  return el;
}
function s(tag, attrs, ...kids) { // SVG element
  const el = document.createElementNS("http://www.w3.org/2000/svg", tag);
  setAttrs(el, attrs);
  append(el, kids);
  return el;
}
function setAttrs(el, attrs) {
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") el.setAttribute("class", v);
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "text") el.textContent = v;
    else el.setAttribute(k, v === true ? "" : v);
  }
}
function append(el, kids) {
  for (const kid of kids.flat(Infinity)) {
    if (kid === null || kid === undefined || kid === false) continue;
    el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
}
const $ = (sel) => document.querySelector(sel);
const getKey = () => sessionStorage.getItem(KEY_STORE) || "";
const isBusy = (r) => r.status === "running" || r.status === "queued";
const cap = (t) => String(t || "").replace(/_/g, " ").replace(/^\w/, (c) => c.toUpperCase());
const nf = new Intl.NumberFormat();
const fmtN = (n) => nf.format(n || 0);
const sevCounts = (c) => Object.fromEntries(SEVERITIES.map((k) => [k, (c && c[k]) || 0]));

function icon(name, size = 14) {
  const paths = {
    check: "M9 16.2 4.8 12l-1.4 1.4L9 19 21 7l-1.4-1.4L9 16.2Z",
    x: "M18.3 5.7 12 12l6.3 6.3-1.4 1.4L10.6 13.4 4.3 19.7 2.9 18.3 9.2 12 2.9 5.7l1.4-1.4 6.3 6.3 6.3-6.3 1.4 1.4Z",
    warn: "M1 21h22L12 2 1 21Zm12-3h-2v-2h2v2Zm0-4h-2v-4h2v4Z",
    clock: "M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20Zm1 11h-5v-2h3V6h2v7Z",
    up: "M7 14l5-5 5 5H7Z", down: "M7 10l5 5 5-5H7Z",
    shield: "M12 2 4 5v6c0 5 3.4 9.7 8 11 4.6-1.3 8-6 8-11V5l-8-3Z",
  };
  return s("svg", { viewBox: "0 0 24 24", width: size, height: size, "aria-hidden": "true" }, s("path", { d: paths[name], fill: "currentColor" }));
}

function toast(msg, isErr = false) {
  const t = $("#toast");
  t.textContent = msg;
  t.className = "toast" + (isErr ? " err" : "");
  t.hidden = false;
  clearTimeout(toast._t);
  toast._t = setTimeout(() => { t.hidden = true; }, isErr ? 6000 : 3500);
}

async function api(path, opts = {}) {
  const headers = Object.assign({}, opts.headers || {});
  if (getKey()) headers["X-API-Key"] = getKey();
  if (opts.json !== undefined) { headers["Content-Type"] = "application/json"; opts.body = JSON.stringify(opts.json); }
  const res = await fetch(path, { method: opts.method || "GET", headers, body: opts.body });
  if (res.status === 401) {
    $("#keyPanel").hidden = false;
    $("#keyInput").focus();
    throw new Error("Unauthorized: enter the API key (API_KEY in .env).");
  }
  if (!res.ok) {
    let detail = res.statusText;
    try { const j = await res.json(); detail = typeof j.detail === "string" ? j.detail : JSON.stringify(j.detail); } catch (_) { /* ignore */ }
    throw new Error(`${res.status}: ${detail}`);
  }
  return opts.raw ? res : res.json();
}

function fmtTime(iso) {
  if (!iso) return "";
  const d = new Date(iso);
  return isNaN(d) ? iso : d.toLocaleString();
}
function shortTime(iso) {
  const d = new Date(iso);
  if (isNaN(d)) return "";
  return d.toLocaleDateString(undefined, { month: "short", day: "numeric" }) + " " +
    d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
}
function ago(iso) {
  const d = new Date(iso);
  if (isNaN(d)) return "";
  const sec = Math.round((Date.now() - d) / 1000);
  if (sec < 60) return "just now";
  if (sec < 3600) return `${Math.round(sec / 60)} min ago`;
  if (sec < 86400) return `${Math.round(sec / 3600)} h ago`;
  return `${Math.round(sec / 86400)} d ago`;
}

function statusPill(run) {
  const st = run.status || "unknown";
  if (isBusy(run)) return h("span", { class: "pill pill-neutral" }, h("span", { class: "spinner sm" }), st);
  if (st === "failed") return h("span", { class: "pill pill-bad" }, icon("x", 12), "failed");
  if (st === "awaiting_review") return h("span", { class: "pill pill-warn" }, icon("clock", 12), "awaiting review");
  if (st === "completed") {
    if (run.report_status && run.report_status !== "approved") return h("span", { class: "pill pill-bad" }, icon("x", 12), "report " + run.report_status);
    return h("span", { class: "pill pill-ok" }, icon("check", 12), "completed");
  }
  return h("span", { class: "pill pill-neutral", text: st });
}
function decisionPill(d, override) {
  if (!d) return h("span", { class: "faint", text: "—" });
  if (override && d !== "BLOCK") return h("span", { class: "pill pill-warn", title: `${override.user}: ${override.reason}` }, icon("check", 12), "Approve (override)");
  if (d === "BLOCK") return h("span", { class: "pill pill-bad" }, icon("x", 12), "Block");
  if (d === "APPROVE_WITH_WARNINGS") return h("span", { class: "pill pill-warn" }, icon("warn", 12), "Approve w/ warnings");
  return h("span", { class: "pill pill-ok" }, icon("check", 12), "Approve");
}
function sevBadge(sev) {
  return h("span", { class: "sev" }, h("span", { class: `dot fill-${sev}` }), sev);
}

/* ---------- tooltip ---------- */
function showTip(evt, title, rows) {
  const t = $("#tip");
  t.replaceChildren(h("div", { class: "t", text: title }),
    ...rows.map(([sw, label, value]) => h("div", { class: "r" }, sw ? h("span", { class: `sw ${sw}` }) : null,
      h("span", { text: label }), value !== undefined ? h("span", { class: "v", text: value }) : null)));
  t.hidden = false;
  moveTip(evt);
}
function moveTip(evt) {
  const t = $("#tip"), pad = 14, r = t.getBoundingClientRect();
  let x = evt.clientX + pad, y = evt.clientY + pad;
  if (x + r.width > innerWidth - 8) x = evt.clientX - r.width - pad;
  if (y + r.height > innerHeight - 8) y = evt.clientY - r.height - pad;
  t.style.left = Math.max(8, x) + "px";
  t.style.top = Math.max(8, y) + "px";
}
function hideTip() { $("#tip").hidden = true; }
function tipOnFocus(el, fn) { // keyboard: show the tooltip next to the focused element
  el.addEventListener("focus", () => { const r = el.getBoundingClientRect(); fn({ clientX: r.right, clientY: r.top }); });
  el.addEventListener("blur", hideTip);
}

/* ================= charts ================= */
function niceTicks(max, count = 4) {
  const raw = Math.max(1, max) / count;
  const p = Math.pow(10, Math.floor(Math.log10(raw)));
  const step = [1, 2, 5, 10].map((m) => m * p).find((v) => v >= raw);
  const ticks = [];
  for (let v = 0; v < max + step; v += step) ticks.push(Math.round(v * 1000) / 1000);
  return ticks.length >= 2 ? ticks : [0, step];
}
function rectPath(x, y, w, hgt) { return `M${x},${y}h${w}v${hgt}h${-w}Z`; }
function roundTopPath(x, y, w, hgt) { // 4px rounded data-end, square at the baseline
  const r = Math.min(4, hgt, w / 2);
  return `M${x},${y + hgt}V${y + r}Q${x},${y} ${x + r},${y}H${x + w - r}Q${x + w},${y} ${x + w},${y + r}V${y + hgt}Z`;
}
function legend(keys) {
  return h("div", { class: "legend" }, keys.map((k) => h("span", {}, h("span", { class: `sw fill-${k}` }), cap(k))));
}
function tableView(headers, rows) {
  return h("details", { class: "tview" }, h("summary", {}, "Show data table"),
    h("div", { class: "tablewrap" }, h("table", { class: "data" },
      h("thead", {}, h("tr", {}, headers.map((x, i) => h("th", { class: i ? "num" : "", text: x })))),
      h("tbody", {}, rows.map((r) => h("tr", {}, r.map((c, i) => h("td", { class: i ? "num" : "", text: String(c) }))))))));
}
function responsive(wrap, draw) {
  let raf = 0, lastW = 0;
  const run = () => { if (!wrap.isConnected) return; const w = wrap.clientWidth; if (w && w !== lastW) { lastW = w; draw(w); } };
  const ro = new ResizeObserver(() => { if (!wrap.isConnected) { ro.disconnect(); return; } cancelAnimationFrame(raf); raf = requestAnimationFrame(run); });
  ro.observe(wrap);
  requestAnimationFrame(run);
}

/** Stacked columns: one column per scan, segments by severity (critical at the baseline). */
function severityColumns(data, height = 250) {
  if (!data.length) return h("div", { class: "empty-chart", text: "No finished scans yet." });
  const wrap = h("div", { class: "chart" });
  responsive(wrap, (W) => {
    const m = { t: 22, r: 8, b: 30, l: 36 }, iw = W - m.l - m.r, ih = height - m.t - m.b;
    const ticks = niceTicks(Math.max(...data.map((d) => d.total)));
    const top = ticks[ticks.length - 1];
    const y = (v) => m.t + ih - (v / top) * ih;
    const band = iw / data.length, bw = Math.min(24, band * 0.62);
    const svgEl = s("svg", { width: W, height, viewBox: `0 0 ${W} ${height}`, role: "img",
      "aria-label": `Findings per scan by severity, ${data.length} scans` });
    ticks.forEach((t) => {
      svgEl.append(s("line", { x1: m.l, x2: W - m.r, y1: y(t), y2: y(t), class: t === 0 ? "axis" : "grid" }),
        s("text", { x: m.l - 8, y: y(t) + 4, class: "tick", "text-anchor": "end", text: fmtN(t) }));
    });
    const every = Math.max(1, Math.ceil(data.length / Math.max(1, Math.floor(iw / 96))));
    data.forEach((d, i) => {
      const cx = m.l + band * i + band / 2, x0 = cx - bw / 2;
      const segs = SEVERITIES.filter((k) => d.counts[k] > 0);
      let acc = 0;
      segs.forEach((k, j) => {
        const v = d.counts[k], yTop = y(acc + v), yBot = y(acc);
        acc += v;
        const hgt = yBot - yTop - (j > 0 ? 2 : 0); // 2px surface gap between stacked segments
        if (hgt < 0.75) return;
        svgEl.append(s("path", { d: j === segs.length - 1 ? roundTopPath(x0, yTop, bw, hgt) : rectPath(x0, yTop, bw, hgt), class: `fill-${k}` }));
      });
      svgEl.append(s("text", { x: cx, y: y(d.total) - 6, class: "cap", "text-anchor": "middle", text: fmtN(d.total) }));
      if (i % every === 0) svgEl.append(s("text", { x: cx, y: height - m.b + 18, class: "tick", "text-anchor": "middle", text: d.label }));
      const hit = s("rect", { x: m.l + band * i, y: m.t, width: band, height: ih, class: "hit", tabindex: "0",
        "aria-label": `${d.title}: ${d.total} findings` });
      const tip = (e) => showTip(e, d.title, [...SEVERITIES.map((k) => [`fill-${k}`, cap(k), fmtN(d.counts[k])]), [null, "Total", fmtN(d.total)], [null, d.sub]]);
      hit.addEventListener("mousemove", tip);
      hit.addEventListener("mouseleave", hideTip);
      tipOnFocus(hit, tip);
      if (d.href) {
        hit.addEventListener("click", () => { hideTip(); location.hash = d.href; });
        hit.addEventListener("keydown", (e) => { if (e.key === "Enter") { hideTip(); location.hash = d.href; } });
      }
      svgEl.append(hit);
    });
    wrap.replaceChildren(svgEl);
  });
  return wrap;
}

/** Horizontal bars. rows: [{label, counts?:{sev:n}, value?, mono?}]; stacked by severity when counts given. */
function hBars(rows, { stacked = true, unit = "findings" } = {}) {
  if (!rows.length) return h("div", { class: "empty-chart", text: "No data." });
  const tot = (r) => (stacked ? SEVERITIES.reduce((a, k) => a + (r.counts[k] || 0), 0) : r.value);
  const max = Math.max(1, ...rows.map(tot));
  return h("div", { class: "hbars" }, rows.map((r) => {
    const total = tot(r);
    const segs = stacked ? SEVERITIES.filter((k) => r.counts[k] > 0).map((k) => h("span", { class: `seg fill-${k}`, style: `flex:${r.counts[k]} 1 0` }))
      : [h("span", { class: "seg fill-series", style: "flex:1 1 0" })];
    const row = h("div", { class: "hrow", tabindex: "0", "aria-label": `${r.label}: ${total} ${unit}` },
      h("div", { class: "hlabel" + (r.mono ? " mono" : ""), title: r.label, text: r.label }),
      h("div", { class: "harea" },
        total > 0 ? h("div", { class: "hbar", style: `width:calc((100% - 44px) * ${total / max})` }, segs) : null,
        h("span", { class: "hval", text: fmtN(total) })));
    const tip = (e) => showTip(e, r.label, stacked
      ? [...SEVERITIES.map((k) => [`fill-${k}`, cap(k), fmtN(r.counts[k] || 0)]), [null, "Total", fmtN(total)]]
      : [["fill-series", cap(unit), fmtN(total)]]);
    row.addEventListener("mousemove", tip);
    row.addEventListener("mouseleave", hideTip);
    tipOnFocus(row, tip);
    return row;
  }));
}

/* ================= shell: key, health, nav, routing, polling ================= */
function initKeyPanel() {
  $("#keyBtn").addEventListener("click", () => { $("#keyPanel").hidden = !$("#keyPanel").hidden; if (!$("#keyPanel").hidden) $("#keyInput").focus(); });
  $("#keyForm").addEventListener("submit", (e) => {
    e.preventDefault();
    const v = $("#keyInput").value.trim();
    if (v) sessionStorage.setItem(KEY_STORE, v);
    $("#keyInput").value = "";
    $("#keyPanel").hidden = true;
    updateKeyBtn();
    toast("API key saved for this tab.");
    state.reports.clear();
    state.listSig = "";
    loadScans().then(route);
  });
  $("#keyClear").addEventListener("click", () => { sessionStorage.removeItem(KEY_STORE); updateKeyBtn(); toast("API key cleared."); });
  updateKeyBtn();
}
function updateKeyBtn() {
  $("#keyBtn").replaceChildren(icon(getKey() ? "check" : "shield", 13), getKey() ? "API key set" : "API key");
}
async function checkHealth() {
  const el = $("#health");
  try {
    const r = await fetch("/health");
    const ok = r.ok && (await r.json()).status === "ok";
    el.className = "pill " + (ok ? "pill-ok" : "pill-bad");
    el.replaceChildren(icon(ok ? "check" : "x", 12), ok ? "API online" : "API error");
  } catch (_) { el.className = "pill pill-bad"; el.replaceChildren(icon("x", 12), "API offline"); }
}

function parseRoute() {
  const hs = location.hash || "#/";
  const m = hs.match(/^#\/scan\/(.+)$/);
  if (m) return { name: "scan", id: decodeURIComponent(m[1]) };
  if (hs.startsWith("#/scans")) return { name: "scans" };
  if (hs.startsWith("#/new")) return { name: "new" };
  return { name: "dashboard" };
}
function route() {
  state.route = parseRoute();
  hideTip();
  document.querySelectorAll(".nav a").forEach((a) => {
    const on = a.dataset.nav === state.route.name || (state.route.name === "scan" && a.dataset.nav === "scans");
    a.classList.toggle("on", on);
    if (on) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
  });
  state.refreshTable = null;
  if (state.route.name === "scan") { showScan(state.route.id); return; }
  state.current = null;
  if (state.route.name === "dashboard") renderDashboard();
  else if (state.route.name === "scans") $("#view").replaceChildren(...scansPage());
  else $("#view").replaceChildren(...newScanPage());
  document.title = { dashboard: "Dashboard", scans: "Scans", new: "New scan" }[state.route.name] + " · CodeGuardian AI";
}

async function loadScans() {
  try {
    const runs = await api("/scans");
    state.scans = runs.sort((a, b) => String(b.updated || "").localeCompare(String(a.updated || "")));
    state.loaded = true;
  } catch (err) {
    if (!state.loaded) toast(err.message, true);
  }
  const pending = state.scans.filter((r) => r.status === "awaiting_review").length;
  $("#navBadge").hidden = !pending;
  $("#navBadge").textContent = pending ? String(pending) : "";
  const sig = state.scans.map((r) => [r.scan_id, r.status, r.updated].join(":")).join("|");
  const changed = sig !== state.listSig;
  state.listSig = sig;
  if (changed) {
    if (state.route.name === "dashboard") renderDashboard();
    else if (state.route.name === "scans" && state.refreshTable) state.refreshTable();
  }
  schedulePoll();
}
// One polling chain: a tick refreshes the list (and the open scan), then reschedules while anything is busy.
function schedulePoll() {
  if (state.pollTimer) return;
  const busy = state.scans.some(isBusy) || (state.current && isBusy(state.current));
  if (busy) state.pollTimer = setTimeout(pollTick, POLL_MS);
}
async function pollTick() {
  state.pollTimer = null;
  try {
    await loadScans();
    if (state.route.name === "scan" && state.current) await showScan(state.current.scan_id, true);
  } finally { schedulePoll(); }
}

async function getReport(id) {
  if (state.reports.has(id)) return state.reports.get(id);
  try {
    const rep = await api(`/scans/${encodeURIComponent(id)}/report.json`);
    state.reports.set(id, rep);
    return rep;
  } catch (_) { return null; }
}

/* ================= dashboard ================= */
let dashToken = 0;
async function renderDashboard() {
  const view = $("#view"), token = ++dashToken;
  if (!state.loaded) {
    view.replaceChildren(pageHead("Security overview", "Loading…"), h("div", { class: "card" }, h("div", { class: "skeleton" })));
    return;
  }
  const runs = state.scans;
  const finished = runs.filter((r) => r.counts && (r.status === "completed" || r.status === "awaiting_review"));
  // repository-level numbers come from full scans (a PR scan only covers the changed files)
  const fullRuns = finished.filter((r) => r.mode !== "pr");
  const basis = fullRuns.length ? fullRuns : finished;
  const basisLabel = fullRuns.length ? "full scan" : "scan";
  const latest = basis[0];
  const rep = latest && latest.report_paths ? await getReport(latest.scan_id) : null;
  if (token !== dashToken || state.route.name !== "dashboard") return; // a newer render won

  if (!runs.length) {
    view.replaceChildren(pageHead("Security overview", "No scans yet"),
      h("div", { class: "empty" }, icon("shield", 28), h("h2", { text: "Run your first scan" }),
        h("p", { class: "muted", text: "Scan a local folder or a git repository. Findings, gate decisions and trends will appear here." }),
        h("a", { class: "btn btn-primary", href: "#/new" }, "New scan")));
    return;
  }

  // latest finished scan per repository (runs are sorted newest first)
  const latestByRepo = new Map();
  for (const r of basis) if (!latestByRepo.has(r.repo)) latestByRepo.set(r.repo, r);
  const openCritical = [...latestByRepo.values()].reduce((a, r) => a + ((r.counts || {}).critical || 0), 0);
  const openMajor = [...latestByRepo.values()].reduce((a, r) => a + ((r.counts || {}).major || 0), 0);
  const blocked = runs.filter((r) => r.decision === "BLOCK").length;
  const awaiting = runs.filter((r) => r.status === "awaiting_review").length;
  const gated = runs.filter((r) => r.decision).length;
  const withReport = runs.filter((r) => r.report_status);
  const approvedPct = withReport.length ? Math.round(100 * withReport.filter((r) => r.report_status === "approved").length / withReport.length) : null;
  const prev = latest && basis.slice(1).find((r) => r.repo === latest.repo && r.mode === latest.mode);
  const delta = prev ? latest.total_findings - prev.total_findings : null;

  const tiles = h("div", { class: "tiles" },
    tile("Scans run", fmtN(runs.length),
      `${runs.filter((r) => r.status === "completed").length} completed · ${runs.filter((r) => r.status === "failed").length} failed · ${runs.filter(isBusy).length} running`),
    tile("Open critical findings", fmtN(openCritical), `${fmtN(openMajor)} major · latest ${basisLabel} of ${latestByRepo.size} repo${latestByRepo.size === 1 ? "" : "s"}`),
    tile("PR scans blocked", fmtN(blocked), gated ? `${awaiting} awaiting review · ${gated} gated scan${gated === 1 ? "" : "s"}` : "no PR-mode scans yet"),
    tile(`Findings in latest ${basisLabel}`, latest ? fmtN(latest.total_findings) : "—",
      latest ? (delta === null ? `${latest.repo} · no earlier ${basisLabel} to compare`
        : h("span", {}, deltaEl(delta), ` vs previous ${basisLabel}`)) : "no finished scan yet"),
    tile("Reports approved", approvedPct === null ? "—" : `${approvedPct}%`, "passed the report-validation agent"));

  // chart: findings per scan by severity (oldest -> newest, last 12)
  const series = finished.slice(0, 12).reverse().map((r) => ({
    title: r.scan_id, label: shortTime(r.updated), sub: `${r.repo} · ${r.mode === "pr" ? "PR" : "full"} scan · ${fmtTime(r.updated)}`,
    counts: sevCounts(r.counts), total: r.total_findings || 0, href: `#/scan/${encodeURIComponent(r.scan_id)}`,
  }));
  const trendCard = h("div", { class: "card" },
    cardHead("Findings per scan, by severity", `Last ${series.length} finished scan${series.length === 1 ? "" : "s"} · hover for details, click to open`),
    legend(SEVERITIES), severityColumns(series),
    tableView(["Scan", ...SEVERITIES.map(cap), "Total"], series.map((d) => [d.title, ...SEVERITIES.map((k) => d.counts[k]), d.total])));

  // attention list
  const attention = runs.filter((r) => r.status === "awaiting_review" || r.status === "failed" || (r.report_status && r.report_status !== "approved"));
  const attentionCard = h("div", { class: "card" },
    cardHead("Needs attention", attention.length ? `${attention.length} item${attention.length === 1 ? "" : "s"}` : ""),
    attention.length ? h("ul", { class: "list" }, attention.slice(0, 6).map((r) => h("li", {},
      h("div", { class: "grow" }, h("div", {}, h("a", { href: `#/scan/${encodeURIComponent(r.scan_id)}`, class: "mono", text: r.scan_id })),
        h("div", { class: "muted", text: `${r.repo || "?"} · ${r.mode === "pr" ? "PR" : "full"} · ${ago(r.updated)}` })),
      statusPill(r))))
      : h("div", { class: "empty-chart" }, icon("check", 18), h("div", { text: "All clear: no failed scans or pending reviews." })));

  // latest-scan breakdowns
  let breakdown = null;
  if (rep && rep.overview) {
    const matrix = rep.overview.matrix || {};
    const catRows = CATEGORIES.map((c) => ({ label: cap(c), counts: Object.fromEntries(SEVERITIES.map((k) => [k, (matrix[k] || {})[c] || 0])) }));
    const files = rep.overview.top_risky_files || [];
    const link = h("a", { href: `#/scan/${encodeURIComponent(latest.scan_id)}`, class: "mono", text: latest.scan_id });
    breakdown = h("div", { class: "grid-2" },
      h("div", { class: "card" }, cardHead(`Latest ${basisLabel}: findings by category`, link),
        legend(SEVERITIES), hBars(catRows),
        tableView(["Category", ...SEVERITIES.map(cap), "Total"], catRows.map((r) => [r.label, ...SEVERITIES.map((k) => r.counts[k]), SEVERITIES.reduce((a, k) => a + r.counts[k], 0)]))),
      h("div", { class: "card" }, cardHead(`Latest ${basisLabel}: riskiest files`, "risk score = 10×critical + 5×major + 2×minor + 1×info"),
        hBars(files.map((f) => ({ label: f.file, value: f.score, mono: true })), { stacked: false, unit: "risk score" }),
        tableView(["File", "Risk score"], files.map((f) => [f.file, f.score]))));
  }

  view.replaceChildren(
    pageHead("Security overview", `${fmtN(runs.length)} scans · last activity ${ago(runs[0].updated)}`,
      h("a", { class: "btn btn-primary", href: "#/new" }, icon("shield", 14), "New scan")),
    tiles,
    h("div", { class: "grid-3-1" }, trendCard, attentionCard),
    breakdown,
    h("div", { class: "card" }, cardHead("Recent scans", null, h("a", { href: "#/scans" }, "View all")), scansTable(runs.slice(0, 6))));
}
function tile(label, value, foot) {
  return h("div", { class: "tile" }, h("div", { class: "label", text: label }), h("div", { class: "value", text: value }), h("div", { class: "foot" }, foot));
}
function deltaEl(d) {
  if (d === 0) return h("span", { class: "delta" }, "no change");
  const good = d < 0; // fewer findings is good
  return h("span", { class: `delta ${good ? "good" : "bad"}` }, icon(d > 0 ? "up" : "down", 14), `${d > 0 ? "+" : "−"}${fmtN(Math.abs(d))}`);
}
function pageHead(title, sub, ...actions) {
  return h("div", { class: "pagehead" }, h("div", { class: "titles" }, h("h1", { text: title }), sub ? h("div", { class: "muted", text: sub }) : null),
    actions.length ? h("div", { class: "actions" }, actions) : null);
}
function cardHead(title, sub, right) {
  return h("div", { class: "card-head" }, h("h2", { text: title }), sub ? h("span", { class: "sub" }, sub) : null, right ? h("div", { class: "right" }, right) : null);
}

/* ================= scans list ================= */
function scansTable(runs) {
  if (!runs.length) return h("div", { class: "empty-chart", text: "No scans match." });
  const tbody = h("tbody", {}, runs.map((r) => {
    const c = sevCounts(r.counts);
    const go = () => { location.hash = `#/scan/${encodeURIComponent(r.scan_id)}`; };
    return h("tr", { class: "click", tabindex: "0", onclick: go, onkeydown: (e) => { if (e.key === "Enter") go(); } },
      h("td", {}, h("div", { class: "mono", text: r.scan_id }), h("div", { class: "muted", text: ago(r.updated) })),
      h("td", { text: r.repo || "?" }), h("td", {}, h("span", { class: "pill pill-brand", text: r.mode === "pr" ? "PR" : "full" })),
      h("td", {}, statusPill(r)), h("td", {}, decisionPill(r.decision, r.override)),
      h("td", { class: "num", text: r.counts ? fmtN(c.critical) : "—" }), h("td", { class: "num", text: r.counts ? fmtN(c.major) : "—" }),
      h("td", { class: "num", text: r.total_findings !== undefined ? fmtN(r.total_findings) : "—" }));
  }));
  return h("div", { class: "tablewrap" }, h("table", {},
    h("thead", {}, h("tr", {}, ["Scan", "Repository", "Mode", "Status", "Gate", "Critical", "Major", "Total"].map((x, i) => h("th", { class: i >= 5 ? "num" : "", text: x })))),
    tbody));
}
function scansPage() {
  const f = state.listFilters;
  const holder = h("div");
  const refresh = () => {
    const rows = state.scans.filter((r) => (!f.status || r.status === f.status) && (!f.mode || r.mode === f.mode) &&
      (!f.q || [r.scan_id, r.repo].join(" ").toLowerCase().includes(f.q)));
    holder.replaceChildren(scansTable(rows));
  };
  state.refreshTable = refresh;
  const statuses = ["queued", "running", "completed", "awaiting_review", "failed"];
  const filters = h("div", { class: "filters" },
    h("select", { "aria-label": "Status", onchange: (e) => { f.status = e.target.value; refresh(); } },
      h("option", { value: "" }, "All statuses"), statuses.map((x) => h("option", { value: x, selected: f.status === x }, cap(x)))),
    h("select", { "aria-label": "Mode", onchange: (e) => { f.mode = e.target.value; refresh(); } },
      h("option", { value: "" }, "All modes"), ["full", "pr"].map((x) => h("option", { value: x, selected: f.mode === x }, x === "pr" ? "PR" : "Full"))),
    h("input", { type: "search", placeholder: "Search scan id or repository…", value: f.q, "aria-label": "Search scans",
      oninput: (e) => { f.q = e.target.value.toLowerCase(); refresh(); } }));
  refresh();
  return [pageHead("Scans", `${fmtN(state.scans.length)} total`,
    h("button", { class: "btn", type: "button", onclick: () => { state.listSig = ""; loadScans(); toast("Refreshed."); } }, "Refresh"),
    h("a", { class: "btn btn-primary", href: "#/new" }, "New scan")),
  h("div", { class: "card" }, filters, holder)];
}

/* ================= new scan ================= */
function newScanPage() {
  const repo = h("input", { name: "repo", required: true, placeholder: "test_repo  or  https://github.com/org/repo.git", spellcheck: "false" });
  const ref = h("input", { name: "ref", value: "HEAD", spellcheck: "false" });
  const mode = h("select", { name: "mode" }, h("option", { value: "full" }, "Full repository (report only)"), h("option", { value: "pr" }, "Selected files (PR gate)"));
  const files = h("textarea", { name: "files", rows: "4", spellcheck: "false", placeholder: "app/db/users.py" });
  const filesWrap = h("label", { hidden: true }, h("span", { class: "lbl" }, "Changed files ", h("span", { class: "muted", text: "(one per line, relative to the repository root)" })), files);
  mode.addEventListener("change", () => { filesWrap.hidden = mode.value !== "pr"; });
  const btn = h("button", { class: "btn btn-primary", type: "submit" }, icon("shield", 14), "Start scan");
  const form = h("form", { class: "stack", onsubmit: async (e) => {
    e.preventDefault();
    const body = { repo: repo.value.trim(), ref: ref.value.trim() || "HEAD", mode: mode.value };
    if (!body.repo) { toast("Enter a repository path or URL.", true); return; }
    if (body.mode === "pr") {
      body.files = files.value.split(/\r?\n/).map((x) => x.trim()).filter(Boolean);
      if (!body.files.length) { toast("Add at least one file for a PR-mode scan.", true); return; }
    }
    btn.disabled = true;
    try {
      const r = await api("/scans", { method: "POST", json: body });
      toast(`Scan ${r.scan_id} started.`);
      await loadScans();
      location.hash = `#/scan/${encodeURIComponent(r.scan_id)}`;
    } catch (err) { toast(err.message, true); }
    finally { btn.disabled = false; }
  } },
  h("label", {}, h("span", { class: "lbl" }, "Repository ", h("span", { class: "muted", text: "(local path or git URL)" })), repo),
  h("div", { class: "row" }, h("label", {}, "Git ref", ref), h("label", {}, "Mode", mode)),
  filesWrap,
  h("div", { class: "row", style: "align-items:center" }, btn, h("span", { class: "hint", text: "With the LLM enabled a scan takes a few minutes; progress updates automatically." })));
  const preset = (label, r, m, fl) => h("button", { class: "btn btn-sm", type: "button", onclick: () => {
    repo.value = r; mode.value = m; files.value = fl || ""; filesWrap.hidden = m !== "pr";
  } }, label);
  return [pageHead("New scan", "Scan a whole repository, or gate a set of changed files like a pull request"),
    h("div", { class: "grid-3-1" },
      h("div", { class: "card" }, cardHead("Scan settings"), form,
        h("div", { class: "stack", style: "margin-top:18px" }, h("h3", { text: "Try the seeded sample" }),
          h("div", { class: "presets" }, preset("Sample repo · full scan", "test_repo", "full"), preset("Sample PR · app/db/users.py", "test_repo", "pr", "app/db/users.py")))),
      h("div", { class: "card" }, cardHead("What happens"),
        h("ol", { class: "steps" },
          h("li", {}, h("b", { text: "Scanner agent" }), " runs Bandit, Semgrep, Ruff, Gitleaks, a dependency audit and built-in rules through MCP tools."),
          h("li", {}, h("b", { text: "Validator agent" }), " re-checks each finding against the code, applies your feedback and drops noise."),
          h("li", {}, h("b", { text: "Report agents" }), " build the HTML / PDF / JSON report and validate it (retry, then fail closed)."),
          h("li", {}, h("b", { text: "PR gate" }), " (PR mode) applies the deterministic policy: critical or major ⇒ BLOCK, minor only ⇒ approve with warnings."))))];
}

/* ================= scan detail ================= */
async function showScan(id, quiet = false) {
  const view = $("#view");
  if (!quiet) view.replaceChildren(h("div", { class: "card progress" }, h("span", { class: "spinner" }), "Loading scan…"));
  let run;
  for (let attempt = 0; ; attempt++) {
    try { run = await api(`/scans/${encodeURIComponent(id)}`); break; }
    catch (err) {
      if (err.message.startsWith("404") && attempt < 3) { await new Promise((r) => setTimeout(r, 1500)); continue; }
      view.replaceChildren(pageHead("Scan not available", id), h("div", { class: "errors", text: err.message }));
      return;
    }
  }
  if (state.route.name !== "scan" || state.route.id !== id) return; // user navigated away
  if (!state.current || state.current.scan_id !== id) { state.tab = "findings"; state.open.clear(); }
  state.current = run;
  if (run.report_paths && state.reportFor !== id) {
    state.report = await getReport(id);
    state.reportFor = state.report ? id : null;
  } else if (!run.report_paths) { state.report = null; state.reportFor = null; }
  const sig = [run.scan_id, run.status, run.report_status, run.decision, run.updated].join("|");
  if (quiet && view.dataset.sig === sig) { schedulePoll(); return; }
  view.dataset.sig = sig;
  document.title = `${id} · CodeGuardian AI`;
  renderScan();
  schedulePoll();
}

function renderScan() {
  const run = state.current, rep = state.report, view = $("#view");
  const es = (rep && rep.executive_summary) || {};
  const counts = sevCounts(run.counts || es.counts_by_severity);
  const nodes = [];

  nodes.push(h("div", { class: "pagehead" },
    h("div", { class: "titles" },
      h("div", { class: "crumbs" }, h("a", { href: "#/scans" }, "Scans"), " / ", run.scan_id),
      h("div", { class: "row", style: "align-items:center" }, h("h1", { class: "mono", text: run.scan_id }), statusPill(run)),
      h("div", { class: "metaline" },
        h("span", {}, "Repository ", h("b", { text: run.repo || "?" })), h("span", {}, "Mode ", h("b", { text: run.mode === "pr" ? "PR" : "full" })),
        es.branch ? h("span", {}, "Ref ", h("b", { text: es.branch })) : null,
        es.model ? h("span", {}, "Model ", h("b", { text: es.model })) : null,
        run.updated ? h("span", {}, "Updated ", h("b", { text: fmtTime(run.updated) })) : null,
        run.trace_id ? h("span", { title: "Search logs: Kibana  trace.id : \"" + run.trace_id + "\"  |  trace: Grafana Explore -> Jaeger" },
          "Trace ID ", h("b", { class: "mono", text: run.trace_id }), " ",
          h("button", { class: "btn btn-sm", type: "button", "aria-label": "Copy trace ID",
            onclick: (ev) => { navigator.clipboard.writeText(run.trace_id); ev.target.textContent = "Copied"; } }, "Copy")) : null)),
    run.report_paths ? h("div", { class: "actions" }, h("span", { class: "muted", text: "Download" }),
      h("button", { class: "btn btn-sm", type: "button", onclick: () => download("pdf") }, "PDF"),
      h("button", { class: "btn btn-sm", type: "button", onclick: () => download("json") }, "JSON"),
      h("button", { class: "btn btn-sm", type: "button", onclick: () => download("html") }, "HTML")) : null));

  if (isBusy(run)) {
    nodes.push(h("div", { class: "card progress" }, h("span", { class: "spinner" }),
      h("div", {}, h("strong", { text: run.status === "queued" ? "Scan queued" : "Scan in progress" }),
        h("div", { class: "muted", text: "Scanner, validator and report agents are running. This page refreshes automatically." }))));
  }
  nodes.push(gateBanner(run, es));
  if (run.errors && run.errors.length) {
    nodes.push(h("div", { class: "errors" }, h("strong", { text: "Errors (fail-closed)" }), h("ul", {}, run.errors.map((e) => h("li", { text: String(e) }))),
      run.error_codes && run.error_codes.length ? h("div", { class: "muted", text: "Error code: " + run.error_codes.join(", ") }) : null,
      run.trace_id ? h("div", { class: "muted", text: "Trace this failure: search trace.id : \"" + run.trace_id + "\" in Kibana, or open the trace in Grafana (Explore -> Jaeger traces)." }) : null));
  }
  if (run.status === "awaiting_review") nodes.push(reviewPanel(run));

  if (run.counts || es.counts_by_severity) {
    nodes.push(h("div", { class: "tiles" },
      tile("Total findings", fmtN(run.total_findings ?? es.total_findings ?? 0), rep ? `${(rep.suppressed || []).length} suppressed` : ""),
      SEVERITIES.map((k) => h("div", { class: "tile" }, h("div", { class: "label" }, h("span", { class: `sw fill-${k}` }), cap(k)),
        h("div", { class: "value", text: fmtN(counts[k]) }),
        h("div", { class: "foot", text: { critical: "blocks a PR", major: "blocks a PR", minor: "PR warning", info: "report only" }[k] })))));
  }

  if (rep && rep.overview && (rep.findings || []).length) {
    const matrix = rep.overview.matrix || {};
    const catRows = CATEGORIES.map((c) => ({ label: cap(c), counts: Object.fromEntries(SEVERITIES.map((k) => [k, (matrix[k] || {})[c] || 0])) }));
    const files = rep.overview.top_risky_files || [];
    nodes.push(h("div", { class: "grid-2" },
      h("div", { class: "card" }, cardHead("Findings by category"), legend(SEVERITIES), hBars(catRows),
        tableView(["Category", ...SEVERITIES.map(cap), "Total"], catRows.map((r) => [r.label, ...SEVERITIES.map((k) => r.counts[k]), SEVERITIES.reduce((a, k) => a + r.counts[k], 0)]))),
      h("div", { class: "card" }, cardHead("Riskiest files", "10×critical + 5×major + 2×minor + 1×info"),
        hBars(files.map((f) => ({ label: f.file, value: f.score, mono: true })), { stacked: false, unit: "risk score" }),
        tableView(["File", "Risk score"], files.map((f) => [f.file, f.score])))));
  }
  if (rep) nodes.push(detailTabs(rep));
  view.replaceChildren(...nodes.filter(Boolean));
}

function gateBanner(run, es) {
  const d = run.decision || (es.gate_result && es.gate_result.decision);
  if (!d) {
    if (isBusy(run)) return null;
    if (run.status === "failed") return h("div", { class: "gate block" }, h("div", { class: "big" }, icon("x", 20), "BLOCK"),
      h("div", { class: "why", text: "The scan failed, so the gate fails closed." }));
    return h("div", { class: "gate neutral" }, h("div", { class: "big" }, icon("shield", 20), "REPORT ONLY"),
      h("div", { class: "why", text: "Full-repository scans are not gated. Use PR mode (or the GitHub webhook) for an APPROVE / APPROVE WITH WARNINGS / BLOCK decision." }));
  }
  const cls = d === "BLOCK" ? "block" : d === "APPROVE_WITH_WARNINGS" ? "warn" : "pass";
  const why = run.override ? `Overridden by ${run.override.user}: ${run.override.reason}`
    : d === "BLOCK" ? "Critical or major issues (or a failed scan / report check) block the merge."
      : d === "APPROVE_WITH_WARNINGS" ? "Only minor issues: merge allowed with warnings." : "No blocking issues found.";
  return h("div", { class: `gate ${cls}` }, h("div", { class: "big" }, icon(cls === "block" ? "x" : cls === "warn" ? "warn" : "check", 20), d.replace(/_/g, " ")),
    h("div", { class: "why", text: why }));
}

function reviewPanel(run) {
  const user = h("input", { name: "user", placeholder: "your name" });
  const reason = h("input", { name: "reason", placeholder: "why this block is acceptable (required to approve)" });
  const approveBtn = h("button", { class: "btn btn-primary", type: "button" }, "Approve override");
  const keepBtn = h("button", { class: "btn btn-danger", type: "button" }, "Keep block");
  const send = async (approve, btn) => {
    if (!user.value.trim()) { toast("Reviewer name is required.", true); return; }
    if (approve && !reason.value.trim()) { toast("A reason is required to approve an override.", true); return; }
    btn.disabled = true;
    try {
      const r = await api(`/scans/${encodeURIComponent(run.scan_id)}/override`, { method: "POST", json: { user: user.value.trim(), reason: reason.value.trim(), approve } });
      toast(`Decision: ${String(r.decision).replace(/_/g, " ")}${r.overridden ? " (overridden)" : ""}`);
      state.reports.delete(run.scan_id); state.reportFor = null;
      await loadScans(); await showScan(run.scan_id);
    } catch (err) { toast(err.message, true); btn.disabled = false; }
  };
  approveBtn.addEventListener("click", () => send(true, approveBtn));
  keepBtn.addEventListener("click", () => send(false, keepBtn));
  return h("div", { class: "card review" },
    cardHead("Human review required", "The PR gate blocked this change. Overrides are recorded with name and reason."),
    h("div", { class: "row" }, h("label", {}, "Reviewer", user), h("label", {}, "Reason", reason), approveBtn, keepBtn));
}

function detailTabs(rep) {
  const card = h("div", { class: "card" });
  const tabs = [["findings", `Findings (${(rep.findings || []).length})`], ["suppressed", `Suppressed (${(rep.suppressed || []).length})`],
    ["report", "HTML report"], ["validation", "Report validation"]];
  card.append(h("div", { class: "tabs", role: "tablist" }, tabs.map(([k, label]) =>
    h("button", { type: "button", role: "tab", class: state.tab === k ? "on" : "", "aria-selected": String(state.tab === k),
      onclick: () => { state.tab = k; renderScan(); } }, label))));
  if (state.tab === "findings") card.append(findingsPanel(rep.findings || [], true));
  else if (state.tab === "suppressed") card.append(findingsPanel(rep.suppressed || [], false));
  else if (state.tab === "report") card.append(reportFrame());
  else card.append(validationPanel(rep.validation_record));
  return card;
}

function findingsPanel(items, allowFeedback) {
  const wrap = h("div");
  const cats = [...new Set(items.map((x) => x.category))].sort();
  const f = state.filters;
  const tableHolder = h("div", { class: "tablewrap" });
  wrap.append(h("div", { class: "filters" },
    h("select", { "aria-label": "Severity", onchange: (e) => { f.sev = e.target.value; renderTable(); } },
      h("option", { value: "" }, "All severities"), SEVERITIES.map((k) => h("option", { value: k, selected: f.sev === k }, cap(k)))),
    h("select", { "aria-label": "Category", onchange: (e) => { f.cat = e.target.value; renderTable(); } },
      h("option", { value: "" }, "All categories"), cats.map((c) => h("option", { value: c, selected: f.cat === c }, cap(c)))),
    h("input", { type: "search", placeholder: "Search title, file, rule, CWE…", value: f.q, "aria-label": "Search findings",
      oninput: (e) => { f.q = e.target.value.toLowerCase(); renderTable(); } })), tableHolder);

  function renderTable() {
    const rows = items.filter((x) => (!f.sev || x.severity === f.sev) && (!f.cat || x.category === f.cat) &&
      (!f.q || [x.title, x.file_path, x.rule_id, x.cwe, x.id, x.tool].join(" ").toLowerCase().includes(f.q)))
      .sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) || String(a.file_path).localeCompare(b.file_path) || a.start_line - b.start_line);
    if (!rows.length) { tableHolder.replaceChildren(h("p", { class: "empty-chart", text: items.length ? "No findings match the filters." : "Nothing here." })); return; }
    const tbody = h("tbody");
    for (const x of rows) {
      const key = x.id + "|" + (x.fingerprint || x.file_path + x.start_line);
      const open = state.open.has(key);
      const toggle = () => { open ? state.open.delete(key) : state.open.add(key); renderTable(); };
      tbody.append(h("tr", { class: "click", tabindex: "0", "aria-expanded": String(open), onclick: toggle,
        onkeydown: (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); toggle(); } } },
        h("td", {}, sevBadge(x.severity)),
        h("td", {}, h("strong", { text: x.title }), h("div", { class: "muted", text: `${x.id || ""} · ${cap(x.category)} · ${x.tool}` })),
        h("td", { class: "loc", text: `${x.file_path}:${x.start_line}${x.end_line > x.start_line ? "-" + x.end_line : ""}` }),
        h("td", {}, x.status ? h("span", { class: "pill pill-neutral", text: x.status }) : "")));
      if (open) tbody.append(h("tr", { class: "detail" }, h("td", { colspan: "4" }, findingDetail(x, allowFeedback))));
    }
    tableHolder.replaceChildren(h("table", {}, h("thead", {}, h("tr", {}, ["Severity", "Finding", "Location", "Status"].map((t) => h("th", { text: t })))), tbody));
  }
  renderTable();
  return wrap;
}

function findingDetail(x, allowFeedback) {
  const refs = (x.references || []).filter(Boolean);
  const node = h("div", {},
    h("div", { class: "detail-grid" },
      h("div", {}, h("h3", { text: "Evidence" }), h("pre", { class: "evidence", text: x.evidence || "" }),
        h("div", { class: "tags" },
          x.rule_id ? h("span", { class: "pill pill-neutral", text: x.rule_id }) : null,
          x.cwe ? h("span", { class: "pill pill-neutral", text: x.cwe }) : null,
          x.owasp ? h("span", { class: "pill pill-neutral", text: x.owasp }) : null,
          x.confidence !== undefined ? h("span", { class: "pill pill-neutral", text: `confidence ${Math.round(x.confidence * 100)}%` }) : null)),
      h("div", {},
        h("h3", { text: "Why it matters" }), h("p", { text: x.explanation || "" }),
        h("h3", { text: "Suggested fix" }), h("p", { text: x.suggested_fix || "" }),
        refs.length ? [h("h3", { text: "Knowledge sources" }), h("p", { class: "muted", text: refs.join(" · ") })] : null,
        x.validation_note ? [h("h3", { text: "Validator note" }), h("p", { class: "muted", text: x.validation_note })] : null)));
  if (allowFeedback && x.fingerprint) node.append(feedbackForm(x));
  return node;
}

function feedbackForm(x) {
  const decision = h("select", { name: "decision" }, h("option", { value: "false_positive" }, "False positive"),
    h("option", { value: "accepted_risk" }, "Accepted risk"), h("option", { value: "fixed" }, "Fixed"));
  const user = h("input", { name: "user", placeholder: "your name" });
  const reason = h("input", { name: "reason", placeholder: "reason (optional)" });
  const btn = h("button", { class: "btn btn-sm", type: "submit" }, "Save feedback");
  const form = h("form", { class: "fbform", onsubmit: async (e) => {
    e.preventDefault();
    if (!user.value.trim()) { toast("Your name is required for feedback.", true); return; }
    btn.disabled = true;
    try {
      await api("/feedback", { method: "POST", json: { repo: state.current.repo, fingerprint: x.fingerprint, decision: decision.value, user: user.value.trim(), reason: reason.value.trim() } });
      toast("Feedback saved. It applies from the next scan of this repository.");
      form.replaceChildren(h("span", { class: "pill pill-ok" }, icon("check", 12), `Marked as ${cap(decision.value)}`));
    } catch (err) { toast(err.message, true); btn.disabled = false; }
  } }, h("label", {}, "Feedback", decision), h("label", {}, "Name", user), h("label", {}, "Reason", reason), btn);
  form.addEventListener("click", (e) => e.stopPropagation());
  form.addEventListener("keydown", (e) => e.stopPropagation());
  return form;
}

function reportFrame() {
  // Sandboxed (no allow-scripts / allow-same-origin): the report cannot run code or read the API key.
  const frame = h("iframe", { class: "reportframe", sandbox: "", title: "HTML report", referrerpolicy: "no-referrer" });
  api(`/scans/${encodeURIComponent(state.current.scan_id)}/report.html`, { raw: true })
    .then((r) => r.text()).then((html) => { frame.srcdoc = html; }).catch((err) => toast(err.message, true));
  return frame;
}

function validationPanel(v) {
  if (!v) return h("p", { class: "muted", text: "No validation record." });
  return h("div", { class: "stack" },
    h("div", {}, h("span", { class: "pill " + (v.approved ? "pill-ok" : "pill-bad") }, icon(v.approved ? "check" : "x", 12), v.approved ? "approved" : "rejected"),
      " ", h("span", { class: "muted", text: `validator: ${v.validator || "?"}` })),
    h("div", {}, h("h3", { text: "Checklist" }), h("ul", {}, (v.checks || []).map((c) => h("li", { text: c })))),
    (v.defects || []).length ? h("div", {}, h("h3", { text: "Defects found and repaired / removed during retries" }),
      h("ul", {}, v.defects.map((d) => h("li", { text: d })))) : null);
}

async function download(fmt) {
  const id = state.current.scan_id;
  try {
    const res = await api(`/scans/${encodeURIComponent(id)}/report.${fmt}`, { raw: true });
    const url = URL.createObjectURL(await res.blob());
    const a = h("a", { href: url, download: `${id}-report.${fmt}` });
    document.body.append(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
  } catch (err) { toast(err.message, true); }
}

/* ================= boot ================= */
document.addEventListener("DOMContentLoaded", () => {
  initKeyPanel();
  window.addEventListener("hashchange", route);
  document.addEventListener("scroll", hideTip, { passive: true });
  checkHealth();
  setInterval(checkHealth, 30000);
  route();
  loadScans();
});
