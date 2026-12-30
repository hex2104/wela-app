/* LENS front-end - vanilla JS, no external libraries (works offline). */
"use strict";

const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

const TYPES = {
  shutdown: { label: "Normal shutdown", short: "Shutdown", color: "var(--ok)" },
  restart: { label: "Restart", short: "Restart", color: "var(--accent)" },
  hard: { label: "Hard shutdown", short: "Hard", color: "var(--bad)" },
  sleep: { label: "Sleep / resume", short: "Sleep", color: "var(--purple)" },
  unknown: { label: "Undetermined", short: "Undetermined", color: "var(--grey)" },
};
const STATE_COLOR = { healthy: "var(--ok)", slow: "var(--warn)", warning: "var(--warn)", reset: "var(--bad)",
  error: "var(--bad)", missing: "var(--bad)", "no data": "var(--grey)", info: "var(--grey)" };
const ICON = {
  warn: '<svg viewBox="0 0 24 24"><path d="M12 9v4M12 17h.01"/><path d="M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"/></svg>',
  info: '<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/></svg>',
  ok: '<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="10"/><path d="m8 12 3 3 5-6"/></svg>',
  pc: '<svg viewBox="0 0 24 24"><rect x="2" y="4" width="20" height="13" rx="2"/><path d="M8 21h8M12 17v4"/></svg>',
  cal: '<svg viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="18" rx="2"/><path d="M16 2v4M8 2v4M3 10h18"/></svg>',
  list: '<svg viewBox="0 0 24 24"><path d="M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01"/></svg>',
  clock: '<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="10"/><path d="M12 6v6l4 2"/></svg>',
  dl: '<svg viewBox="0 0 24 24"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4M7 10l5 5 5-5M12 15V3"/></svg>',
  trash: '<svg viewBox="0 0 24 24"><path d="M3 6h18M8 6V4h8v2M19 6l-1 14H6L5 6"/></svg>',
  folder: '<svg viewBox="0 0 24 24"><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/></svg>',
  file: '<svg viewBox="0 0 24 24"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6"/></svg>',
  play: '<svg viewBox="0 0 24 24"><path d="m5 3 14 9-14 9V3z"/></svg>',
  x: '<svg viewBox="0 0 24 24"><path d="M18 6 6 18M6 6l12 12"/></svg>',
  flask: '<svg viewBox="0 0 24 24"><path d="M9 3h6M10 3v6L4 20a1 1 0 0 0 .9 1.5h14.2A1 1 0 0 0 20 20l-6-11V3"/></svg>',
  pen: '<svg viewBox="0 0 24 24"><path d="M4 20l1-4.2L16.2 4.6a2 2 0 0 1 2.8 0l.4.4a2 2 0 0 1 0 2.8L8.2 19z"/><path d="M14.2 6.6l3.2 3.2"/></svg>',
  redo: '<svg viewBox="0 0 24 24"><path d="M20 12a8 8 0 1 1-2.4-5.7L20 8.6"/><path d="M20 3.6v5h-5"/></svg>',
  check: '<svg viewBox="0 0 24 24"><path d="m5 12.5 4.5 4.5L19 7.5"/></svg>',
  grow: '<svg viewBox="0 0 24 24"><path d="M15 3h6v6M9 21H3v-6M21 3l-7 7M3 21l7-7"/></svg>',
  shrink: '<svg viewBox="0 0 24 24"><path d="M4 14h6v6M20 10h-6V4M14 10l7-7M3 21l7-7"/></svg>',
  ai: '<svg viewBox="0 0 24 24"><path d="M11 3.5l1.7 4.6 4.6 1.7-4.6 1.7L11 16.1l-1.7-4.6-4.6-1.7 4.6-1.7z"/><path d="M18.5 14.5l.8 2.2 2.2.8-2.2.8-.8 2.2-.8-2.2-2.2-.8 2.2-.8z"/></svg>',
};

/* v: search / filter inputs by element id, kept while the case is open */
const S = { cases: [], c: null, tab: "overview", filter: "all", v: {}, tl: null, selected: null, settings: null };

/* ------------------------------------------------------------------ utils */
const store = {
  /* "wela.": the keys from before the rename to LENS, so a viewer keeps their theme, time zone and choices */
  get(k, d) { try { const v = localStorage.getItem("lens." + k) ?? localStorage.getItem("wela." + k); return v === null ? d : JSON.parse(v); } catch { return d; } },
  set(k, v) { try { localStorage.setItem("lens." + k, JSON.stringify(v)); } catch { /* ignore */ } },
};
const debounce = (fn, ms = 150) => { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); }; };
/* search: event IDs ("41" or "41, 6008") match exactly, anything else is a text search. null = no search */
function matcher(q) {
  q = (q || "").trim().toLowerCase();
  if (!q) return null;
  if (/^\d+(?:[\s,;]+\d+)*$/.test(q)) { const ids = new Set(q.split(/[\s,;]+/).map(Number)); return (eids) => eids.some((x) => ids.has(+x)); }
  return (eids, text) => text.toLowerCase().includes(q);
}
const searchBox = (id, cls = "") => `<input type="search" id="${id}" class="${cls}" placeholder="Event ID or text" aria-label="Search: event ID or text" autocomplete="off">`;
/* inputs that keep their value in S.v across re-renders and redraw on change */
function bind(ids, draw) {
  ids.forEach((id) => {
    const el = $("#" + id); if (!el) return;
    if (S.v[id] != null) el.value = S.v[id];
    const sel = el.tagName === "SELECT";
    el[sel ? "onchange" : "oninput"] = debounce(() => { S.v[id] = el.value; draw(); }, sel ? 0 : 150);
  });
}
async function api(path, opts = {}) {
  const r = await fetch(path, { headers: { "Content-Type": "application/json" }, ...opts });
  const j = await r.json().catch(() => ({}));
  if (r.status === 401 && j.signin && Auth.user()) { location.reload(); throw new Error("Signed out: sign in again"); }   // the 12 hours ran out
  if (!r.ok) throw Object.assign(new Error(j.error || `Request failed (${r.status})`), { status: r.status, data: j });
  return j;
}
function toast(msg) {
  const t = $("#toast"); t.textContent = msg; t.classList.add("show");
  clearTimeout(toast._t); toast._t = setTimeout(() => t.classList.remove("show"), 2600);
}
function tzOffset() {
  const v = $("#tzSelect").value;
  return v === "local" ? -new Date().getTimezoneOffset() : parseInt(v, 10) || 0;
}
function tzLabel() {
  const m = tzOffset(); if (!m) return "UTC";
  const a = Math.abs(m); return `UTC${m > 0 ? "+" : "-"}${String(Math.floor(a / 60)).padStart(2, "0")}:${String(a % 60).padStart(2, "0")}`;
}
function tsOf(iso) { return iso ? Date.parse(iso) / 1000 : null; }
function fmtTs(ts, withSec = true) {
  if (ts == null) return "—";
  const d = new Date((ts + tzOffset() * 60) * 1000);
  const p = (n) => String(n).padStart(2, "0");
  return `${d.getUTCFullYear()}-${p(d.getUTCMonth() + 1)}-${p(d.getUTCDate())} ${p(d.getUTCHours())}:${p(d.getUTCMinutes())}${withSec ? ":" + p(d.getUTCSeconds()) : ""}`;
}
const fmt = (iso, s = true) => fmtTs(tsOf(iso), s);
function fmtDur(sec) {
  if (sec == null) return "—";
  sec = Math.round(sec);
  if (sec < 60) return `${sec}s`;
  if (sec < 3600) return `${Math.floor(sec / 60)}m ${sec % 60}s`;
  if (sec < 86400) return `${Math.floor(sec / 3600)}h ${Math.floor((sec % 3600) / 60)}m`;
  return `${Math.floor(sec / 86400)}d ${Math.floor((sec % 86400) / 3600)}h`;
}
const chip = (type, text) => `<span class="chip ${esc(type).replace(/\s/g, "")}"><i></i>${esc(text ?? TYPES[type]?.short ?? type)}</span>`;
const stateChip = (s) => `<span class="chip ${esc(s || "nodata").replace(/\s/g, "")}">${esc(s || "no data")}</span>`;
function confBar(c) {
  const col = c >= 0.8 ? "var(--ok)" : c >= 0.6 ? "var(--accent)" : c >= 0.35 ? "var(--warn)" : "var(--bad)";
  return `<div class="conf"><div class="bar"><b style="width:${Math.round(c * 100)}%;background:${col}"></b></div><span>${confPct(c)}</span></div>`;
}
const confPct = (c) => (c ? `${Math.round(c * 100)}%` : "—");   // no verdict, no score
const confColor = (c) => (c >= 0.8 ? "var(--ok)" : c >= 0.6 ? "var(--accent)" : c >= 0.35 ? "var(--warn)" : "var(--bad)");
const CAUSE_CLS = { likely: "error", possible: "warning", no_evidence: "noevidence", unknown: "nodata", "n/a": "nodata" };
const EFFECT_CLS = { missing: "error", errors: "error", warnings: "warning", none: "healthy", unknown: "nodata" };
const causeChip = (d) => (d?.cause ? `<span class="chip ${CAUSE_CLS[d.cause]}">${esc(d.cause_label)}</span>` : "");
const effectChip = (d) => (d?.effect ? `<span class="chip ${EFFECT_CLS[d.effect]}">${esc(d.effect_label)}</span>` : "");
const isSuspect = (it) => ["likely", "possible"].includes(it.drive?.cause);
const hitAfter = (it) => ["errors", "missing"].includes(it.drive?.effect);
/* which drive: the highlighted vendor (Samsung) gets its own colour everywhere */
const HV = () => S.c?.highlight_vendor || "Samsung";
const isHl = (x) => x === "yes" || x === "probably";
const hlCycle = (it) => isHl(it.drive?.highlight);
const HL_CLS = { yes: "sam", probably: "samp", no: "other", unknown: "nodata" };
const hlChip = (d) => (d?.highlight && HL_CLS[d.highlight] ? `<span class="chip ${HL_CLS[d.highlight]}">${esc(d.highlight_label)}</span>` : "");
function devBadge(e) {
  const tip = esc(`${e.dev || "Drive not identified"} · ${e.dev_basis || ""}`);
  if (e.hl === "yes") return `<span class="chip sam" title="${tip}">${esc(HV())}</span>`;
  if (e.hl === "probably") return `<span class="chip samp" title="${tip}">${esc(HV())}</span>`;
  if (e.hl === "no") return `<span class="chip other" title="${tip}">${esc(e.vendor || "other drive")}</span>`;
  return "";
}
const devLine = (e) => (e.dev_basis && e.state !== "info" ? `<div class="wd">${esc(e.dev ? `Drive: ${e.dev} · ${e.dev_basis}` : `Drive ${e.dev_basis}`)}</div>` : "");
/* what triggered it (software) */
const SW_CLS = { confirmed: "sw", likely: "sw", possible: "swp" };
const swChip = (s) => (s?.trigger ? `<span class="chip ${SW_CLS[s.strength] || "nodata"}" title="${esc(s.strength_label)}">${esc(s.label)}</span>` : "");
const isSoftware = (it) => ["confirmed", "likely", "possible"].includes(it.software?.strength) && it.software?.trigger !== "user";
const swLabel = (k) => S.c?.trigger_labels?.[k] || k;
/* whose account the shutdown request ran under: "DEMO\engineer · user account", "NT AUTHORITY\SYSTEM · Windows itself" */
const accountText = (init) => (init?.user ? init.user + (init.account_label ? ` · ${init.account_label}` : "") : "");
function fmtOff(s) {
  if (s == null) return "";
  const a = Math.abs(s);
  return (s < 0 ? "−" : "+") + (a >= 60 ? fmtDur(a) : `${a < 10 && a % 1 ? a.toFixed(1) : Math.round(a)}s`);
}
/* when it went off (or to sleep) and when it came back; a case from before Dec 2026 has the last sign of life instead */
const offOn = (x) => (x.type === "sleep" ? [x.start_ts, x.end_ts] : [x.off_ts ?? x.last_alive_ts, x.boot_ts]);
/* the time a power cycle goes by in lists and under its title: when the PC was started (a sleep: when it went to sleep) */
const startOf = (x) => (x.type === "sleep" ? x.time : x.start_time);
const EARLY = "before the log begins";
/* the power cycles around a moment: time since the boot / wake of the one before, to the power-off / sleep of the next */
const bisect = (arr, before) => { let lo = 0, hi = arr.length; while (lo < hi) { const m = (lo + hi) >> 1; if (before(arr[m])) lo = m + 1; else hi = m; } return lo; };
const cycLink = (x, label = `${x.id} ${TYPES[x.type].short}`) => `<a class="cyc" data-id="${esc(x.id)}" title="${esc(x.subtype)}">${esc(label)}</a>`;
function cycleMarks() {
  if (S.cm?.c !== S.c) {
    const m = S.c.items.map((x) => {
      const [off, on] = offOn(x);
      return { x, off: off ?? on, on };
    });
    S.cm = { c: S.c, ons: m.filter((o) => o.on != null).sort((a, b) => a.on - b.on), offs: m.filter((o) => o.off != null).sort((a, b) => a.off - b.off) };
  }
  return S.cm;
}
function nearCell(t) {
  const { ons, offs } = cycleMarks(), i = bisect(offs, (o) => o.off < t), cur = offs[i - 1];
  if (cur?.on > t) return `<div>during ${cycLink(cur.x)}</div>`;
  const prev = ons[bisect(ons, (o) => o.on <= t) - 1], next = offs[i];
  return (prev ? `<div>${fmtDur(t - prev.on)} after ${cycLink(prev.x)}</div>` : "") + (next ? `<div>${fmtDur(next.off - t)} before ${cycLink(next.x)}</div>` : "");
}
/* table rows open their event; a power cycle link in them opens the power cycle */
function onRows(el, open) {
  el.onclick = (ev) => {
    const a = ev.target.closest("a.cyc"); if (a) return openDetail(a.dataset.id);
    const r = ev.target.closest("tr.click"); if (r) open(r);
  };
}
/* long tables: the first rows at once, the next ones as the end of the table scrolls into view */
const PAGE = 150;
function pageRows(table, head, rows, rowHtml, empty) {
  table._io?.disconnect();
  if (!rows.length) { table.innerHTML = `<tr><td class="empty">${empty}</td></tr>`; return; }
  table.innerHTML = `${head}<tbody></tbody><tfoot><tr><td class="tmore" colspan="20"></td></tr></tfoot>`;
  const body = table.tBodies[0], foot = table.tFoot, note = foot.querySelector("td");
  let n = 0;
  const more = () => {
    const end = Math.min(rows.length, n + PAGE);
    body.insertAdjacentHTML("beforeend", rows.slice(n, end).map(rowHtml).join(""));
    n = end;
    if (n < rows.length) note.textContent = `Showing ${n.toLocaleString()} of ${rows.length.toLocaleString()} · scroll for more`;
    else { table._io?.disconnect(); foot.remove(); }
  };
  note.onclick = more;
  more();
  if (n >= rows.length) return;
  const io = new IntersectionObserver((es) => {   // observing again re-checks: still in view loads the next page
    if (!es[0].isIntersecting) return;
    more();
    if (n < rows.length) { io.unobserve(foot); io.observe(foot); }
  }, { root: table.closest(".tbl-wrap"), rootMargin: "400px" });
  io.observe(foot);
  table._io = io;
}

/* ------------------------------------------------------------------ sidebar */
async function loadCases() {
  try { S.cases = await api("/api/cases"); } catch (e) { if (!Auth.team() || e.status) S.cases = []; }   // over a network: a broken line leaves the list
  const now = Auth.team() && S.c && S.cases.find((c) => c.id === S.c.id);
  if (now && now.name !== S.c.case_name) { S.c.case_name = now.name; nameShow(); }                      // whose case it is gave it another name
  drawCases();
}
function drawCases() {
  const el = $("#caseList"), list = Auth.team() ? teamCases(S.cases) : S.cases;
  el.innerHTML = (Auth.team() ? teamSideHtml(S.cases) : "") + (list.map((c) => `
    <div class="case-item ${S.c && S.c.id === c.id ? "active" : ""}" data-id="${esc(c.id)}">
      <div class="t">${esc(c.name)}</div>
      <div class="m"><span>${esc(fmt(c.generated, false))}</span>${c.owner?.name && Auth.team() ? `<span class="own" title="Analysed by ${esc(c.owner.name)}">${esc(c.owner.name)}</span>` : ""}
        <span class="dotc" title="Hard shutdowns"><i style="background:var(--${c.counts?.hard ? "bad" : "ok"})"></i>${c.counts?.hard ?? 0}</span></div>
    </div>`).join("") || (Auth.team() && T.jobs.length ? "" : `<div class="muted small pad">${S.cases.length ? "None found" : "No cases yet"}</div>`));
  $$(".case-item[data-id]", el).forEach((n) => n.addEventListener("click", () => openCase(n.dataset.id)));
  if (Auth.team()) teamWireSide(el);
}

/* ------------------------------------------------------------------ home */
function renderHome() {
  S.c = null; closeDrawer(); loadCases(); document.title = "LENS"; $("#main").classList.replace("pulsebg", "homebg") || $("#main").classList.add("homebg");
  const st = S.settings || {};
  $("#main").innerHTML = `
  <div class="home">
    <div class="card hero">
      ${Auth.user() ? `<div class="hello">Welcome, ${esc(firstName(Auth.user()))}</div>` : ""}
      <h1>Analyze Windows event logs</h1>
      <p>Give LENS a claim's log folder or <b>.evtx</b> files. It rebuilds every power cycle and shows what the drive and the
         apps were doing around each one.
         <span class="hint" title="From a folder LENS reads System, Application, Storport (Operational, Health) and Partition (Diagnostic), which names the drives; a file you add by itself is always read.">Which logs?</span></p>
      ${Auth.team() ? teamDropHtml() : `<div class="dropzone">
        <textarea id="paths" spellcheck="false" autocomplete="off" aria-label="Log files or folders, one per line" placeholder="One file or folder per line, e.g.&#10;D:\\Claims\\DELL-12345\\Logs&#10;D:\\Claims\\DELL-12345\\System.evtx"></textarea>
      </div>`}
      <div class="row" id="actions" style="margin-top:12px">
        <button class="btn" id="pickFolder">${ICON.folder} Browse folder</button>
        <button class="btn" id="pickFiles">${ICON.file} Browse files</button>
        <input type="text" id="caseName" placeholder="Case name (optional)" aria-label="Case name (optional)" autocomplete="off" style="width:220px">
        <div class="spacer"></div>
        <button class="btn ghost" id="demoBtn">${ICON.flask} Try demo data</button>
        <button class="btn primary" id="analyzeBtn">${ICON.play} Analyze</button>
      </div>
      <div class="err" id="err"></div>
      <label class="adv">Look at the drive's events in the
        <select id="s_drive">${driveWindows(st.drive_window_s ?? 60).map((v) => `<option value="${v}" ${v === (st.drive_window_s ?? 60) ? "selected" : ""}>${v < 120 ? `${v} seconds` : `${+(v / 60).toFixed(1)} minutes`}</option>`).join("")}</select>
        before each power-off and after each start</label>
    </div>
    <div class="steps">
      ${[["Merge", "All logs become one timeline, checked for gaps."],
         ["Classify", "Each boot tells how the session before it ended."],
         ["Correlate", "The drive's events and the apps' crashes and updates around every power cycle."],
         ["Score", "A confidence for every verdict, with the reason for each point taken off."]]
        .map(([b, s], i) => `<div class="card step"><div class="n"><i>${i + 1}</i>${ICON.check}</div><b>${b}</b><span>${s}</span></div>`).join("")}
    </div>
  </div>`;
  $("#pickFolder").onclick = () => pick("folder");
  $("#pickFiles").onclick = () => pick("files");
  $("#analyzeBtn").onclick = () => analyze(false);
  $("#demoBtn").onclick = () => analyze(true);
  $("#paths")?.addEventListener("keydown", (e) => { if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) analyze(false); });
  if (Auth.team()) teamWireHome();
}
/* the one setting asked for here; the others keep the values in lens/catalog.py, or lens_config.json's */
const driveWindows = (own) => [...new Set([30, 60, 120, 300, own])].sort((a, b) => a - b);
const readSettings = () => ({ drive_window_s: +$("#s_drive").value });
async function pick(kind) {
  if (Auth.team()) return teamPick(kind);
  try {
    const r = await api("/api/pick", { method: "POST", body: JSON.stringify({ kind }) });
    if (r.paths?.length) {
      const ta = $("#paths");
      ta.value = (ta.value.trim() ? ta.value.trim() + "\n" : "") + r.paths.join("\n");
    }
  } catch (e) { showErr(e.message); }
}
function showErr(msg) { const el = $("#err"); if (!el) return toast(msg); el.textContent = msg; el.style.display = msg ? "block" : "none"; }
async function analyze(demo) {
  if (Auth.team()) return teamAnalyze(demo);
  if (S.busy) return toast("An analysis is still running");
  showErr("");
  const paths = $("#paths").value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
  if (!demo && !paths.length) return showErr("Add at least one .evtx file or a folder.");
  const job = crypto.randomUUID?.() || `${Date.now().toString(36)}-${Math.random().toString(36).slice(2)}`;
  const body = { paths, name: $("#caseName").value.trim() || undefined, settings: readSettings(), job };
  const view = progressView(job);
  S.busy = true;
  try {
    const r = await api(demo ? "/api/demo" : "/api/analyze", { method: "POST", body: JSON.stringify(body) });
    const here = await view.done(r);   // false: another case or a new analysis was opened meanwhile
    if (here) { S.c = r; S.tab = "overview"; S.filter = "all"; S.v = {}; S.tl = null; }
    await loadCases();
    if (here) { renderCase(); watchWords(); }
    view.close();
    toast(`Analyzed ${r.event_count.toLocaleString()} events in ${r.analysis_seconds}s${r.skipped_files ? ` · ${r.skipped_files} other logs skipped` : ""}${here ? "" : ` · ${r.case_name} is in Recent cases`}`);
  } catch (e) {
    view.close();
    if (e.data?.cancelled) toast("Analysis stopped"); else showErr(e.message);
  } finally { S.busy = false; }
}
/* the analysis as it runs, polled from /api/progress: the buttons give way to what LENS is doing - the log it reads
   and the events so far, then each step, the time taken and Cancel - and the four steps below light up in turn.
   Over it lies the lens (lensOver), which says the same; continued in the background, the page is as described here.
   PROG: step -> [which of the four, where the bar starts, where it ends]
   fed: a team's page asks by itself and hands over what it hears (set); fed.stop is told of Cancel */
const PROG = { start: [0, 0, 2], upload: [0, 0, 30], queued: [0, 0, 30], lost: [0, 0, 0], read: [0, 0, 52], merge: [0, 52, 57], classify: [1, 57, 68],
  correlate: [2, 68, 75], review: [3, 75, 78], save: [3, 78, 100], done: [4, 100, 100] };
const progFound = (s) => (s.power_cycles != null ? `${plural(s.power_cycles, "power cycle")} · ${plural(s.sleeps, "sleep")}` : s.events ? plural(s.events, "event") : "");
const progWords = (s) => ({
  start: ["Starting", ""],
  upload: [`Sending ${s.file}`, `${s.n > 1 ? `log ${s.i + 1} of ${s.n} · ` : ""}${teamSize(s.sent || 0)} of ${teamSize(s.total || 0)}`],
  queued: ["Waiting for its turn", s.place > 1 ? `${plural(s.place - 1, "analysis").replace("analysiss", "analyses")} before it` : "next in line"],
  lost: ["The PC that runs LENS does not answer", "trying again"],
  read: [`Reading ${s.file}`, [s.n > 1 && `log ${s.i + 1} of ${s.n}`, s.events && plural(s.events, "event")].filter(Boolean).join(" · ")],
  merge: ["Merging the logs into one timeline", progFound(s)],
  classify: ["Rebuilding the power cycles", progFound(s)],
  correlate: ["Checking the drive and the apps around each one", progFound(s)],
  review: ["Scoring each verdict", progFound(s)],
  save: ["Saving the case", progFound(s)],
  done: ["Done", progFound(s)],
})[s.step] || [String(s.step), ""];
/* how far it is, in percent, from how far it was */
function progPct(st, pct) {
  const [, a, b] = PROG[st.step] || PROG.start;
  const f = st.step === "read" ? st.all : ["save", "upload"].includes(st.step) ? st.frac : null;   // how far, where the step says
  const moving = st.step === "save" ? st.frac > 0 : st.step === "read" && st.frac != null || ["upload", "queued", "lost"].includes(st.step);
  /* a step that does not say how far creeps on towards its end, so the bar never stands still */
  return st.step === "done" ? 100 : Math.min(b, Math.max(pct, a + (b - a) * (f || 0), moving ? 0 : pct + (b - pct) * (st.step === "read" ? 0.02 : 0.08)));
}
/* LENS's own lens over the page while logs are analysed: the pulse runs in it, its rim fills as the analysis goes on, and below it are the
   step, its counts and the four steps. show([what, counts], which of the four, percent, since when); stop: Cancel was clicked;
   left: it goes on in the background, the page is free again */
function lensOver(label, stop, left) {
  const v = document.createElement("div"), pulse = "M46 138H92l16 -34 l24 74 l18 -54 l12 14H218";
  v.className = "ag"; v.tabIndex = -1;
  v.setAttribute("role", "dialog"); v.setAttribute("aria-modal", "true"); v.setAttribute("aria-label", label);
  v.innerHTML = `<svg class="ag-lens" viewBox="0 0 300 300" aria-hidden="true"><defs><linearGradient id="agInk" gradientUnits="userSpaceOnUse" x1="30" y1="30" x2="260" y2="270"><stop offset="0" stop-color="#5c6ad0"/><stop offset="1" stop-color="#1f93a1"/></linearGradient></defs>
      <path class="hn" d="M210 210l52 52"/><circle class="gl" cx="132" cy="132" r="104"/><circle class="rg" cx="132" cy="132" r="104"/><circle class="ar" pathLength="100" cx="132" cy="132" r="104" transform="rotate(-90 132 132)"/>
      <path class="bg" d="${pulse}"/><path class="fg" pathLength="100" d="${pulse}"/></svg>
    <b class="ag-t" aria-live="polite"></b><span class="ag-s"></span>
    <div class="ag-st">${["Merge", "Classify", "Correlate", "Score"].map((x, i) => `<span><i><em>${i + 1}</em>${ICON.check}</i>${x}</span>`).join("<u></u>")}</div>
    <div class="row ag-f"><span class="ag-c"></span><button class="btn ghost" data-bg>Continue in the background</button><button class="btn" data-stop>Cancel</button></div>`;
  const steps = $$(".ag-st span", v), title = $(".ag-t", v), sub = $(".ag-s", v), clock = $(".ag-c", v), arc = $(".ar", v), no = $("[data-stop]", v);
  const open = () => v.classList.contains("on");
  const close = () => {
    if (!open()) return;
    v.classList.remove("on"); document.body.classList.remove("veiled"); layer(v, false); setTimeout(() => v.remove(), 220);
  };
  const leave = () => { close(); left?.(); };
  $("[data-bg]", v).onclick = leave;
  no.onclick = () => { no.disabled = true; stop(); };
  v.onkeydown = (e) => { if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); leave(); } };
  document.body.append(v); document.body.classList.add("veiled"); void v.offsetWidth; v.classList.add("on"); layer(v, true); v.focus({ preventScroll: true });
  return { open, close, show([t, s], k, pct, t0) {
    steps.forEach((el, i) => { el.classList.toggle("done", i < k); el.classList.toggle("run", i === k); });
    if (title.textContent !== t) title.textContent = t;
    sub.textContent = s; clock.textContent = fmtDur((Date.now() - t0) / 1000); arc.style.strokeDasharray = `${pct.toFixed(1)} 100`;
  } };
}
function progressView(job, fed) {
  const acts = $("#actions"), t0 = Date.now();
  const cards = $$(".steps .step"), locked = $$("#paths, #caseName, #s_drive"), drop = $("#teamDrop");
  const pulse = "M2 14h16l4-9 6 16 5-12 3 5h26";   // the logo's pulse, traced while it works
  acts.hidden = true; locked.forEach((x) => (x.disabled = true)); drop?.classList.add("off");
  acts.insertAdjacentHTML("afterend", `<div class="prog" id="prog">
    <div class="prog-h"><svg class="prog-pulse" viewBox="0 0 64 24" aria-hidden="true"><path class="bg" d="${pulse}"/><path class="fg" pathLength="100" d="${pulse}"/></svg>
      <div class="prog-t"><b id="progT" aria-live="polite">Starting</b><span id="progS"></span></div>
      <span class="prog-clock" id="progC"></span><button class="btn ghost" id="progX">Cancel</button></div>
    <div class="prog-bar"><b id="progB"></b></div></div>`);
  $(".steps")?.classList.add("live");
  const box = $("#prog"), stop = $("#progX");
  let st = { step: "start" }, pct = 0, asking = false, stopping = false, final = false, timer = null;
  const lens = lensOver("The analysis is running", () => stop.click(), () => paint());
  const paint = () => {
    if (!box.isConnected) { lens.close(); return clearInterval(timer); }
    const [k] = PROG[st.step] || PROG.start;
    pct = progPct(st, pct);
    const [t, sub] = stopping && !final ? ["Stopping", "at the next check"] : progWords(st);
    if (lens.open()) return lens.show([t, sub], k, pct, t0);      // what is under it is drawn when it is uncovered
    cards.forEach((el, i) => { el.classList.toggle("done", i < k); el.classList.toggle("run", i === k); });
    if ($("#progT").textContent !== t) $("#progT").textContent = t;
    $("#progS").textContent = sub;
    $("#progC").textContent = fmtDur((Date.now() - t0) / 1000);
    $("#progB").style.width = `${pct.toFixed(1)}%`;
  };
  const poll = async () => {
    if (asking || final) return;
    asking = true;
    try { const s = await api(`/api/progress/${encodeURIComponent(job)}`); if (!final && s?.step) st = s; }
    catch { /* not started yet, or just finished */ }
    finally { asking = false; }
  };
  timer = setInterval(() => { if (!fed) poll(); paint(); }, 250);
  paint();
  stop.onclick = async () => {
    stopping = true; stop.disabled = true; paint(); fed?.stop?.();
    try { await api(`/api/progress/${encodeURIComponent(job)}/cancel`, { method: "POST" }); } catch { /* it finished meanwhile */ }
  };
  return {
    set(s) { if (!final && s?.step) st = s; },
    open: () => box.isConnected, over: lens.open,
    async done(r) {
      final = true;
      st = r ? { step: "done", events: r.event_count, power_cycles: r.counts?.power_cycles, sleeps: (r.items?.length ?? 0) - (r.counts?.power_cycles ?? 0) } : { ...st, step: "done" };
      if (!box.isConnected) { clearInterval(timer); return false; }
      box.classList.add("done"); stop.hidden = true; paint();
      if (!lens.open()) await new Promise((ok) => setTimeout(ok, 450));   // a moment on Done, so the four steps are seen to finish; the lens stays until the case is there
      clearInterval(timer);
      return box.isConnected;
    },
    close() {
      clearInterval(timer); lens.close();
      if (!box.isConnected) return;
      box.remove(); acts.hidden = false; locked.forEach((x) => (x.disabled = false)); drop?.classList.remove("off");
      $(".steps")?.classList.remove("live"); cards.forEach((el) => el.classList.remove("run", "done"));
    },
  };
}

/* ------------------------------------------------------------------ case view */
/* a case analysed before the renames reads as a new one would (lens/engine.py RENAMED, used for exports) */
const RENAMED = { "Inferred: no stop events before boot": "Unexpected shutdown (no stop events)",
  "Power lost during sleep (inferred)": "Did not wake from sleep/hibernate", "Power lost during sleep/hibernate": "Did not wake from sleep/hibernate",
  "Inferred: log ends with no stop events and no 41/6008 on boot": "Judged from what is missing: the session ends with no stop events, and the boot logged no 41/6008",
  "Inferred: machine was asleep and next event is a fresh boot, with no stop or 41/6008 events": "Judged from what is missing: the machine was asleep and the next event is a fresh boot, with no stop events and no 41/6008" };
/* and its trigger labels read as today's (lens/engine.py RELABEL): no questions, no "Can't tell" */
const RELABEL = { "Not logged": "Request not logged", "No software evidence": "No trigger found", "Can't tell": "Undetermined", Likely: "Logged by Windows", Possibly: "Seen before it" };
/* the drive before a power cycle was said as a guess at the cause until 23 Dec 2026: it is said as logged now */
const OLD_CAUSE = { likely: "Drive problems", possible: "Drive warnings", no_evidence: "No drive problem logged", unknown: "Not in the log", "n/a": "Stopped normally" };
function upgrade(c) {
  const nw = (k) => RENAMED[k] ?? k, hb = {}, rl = (k) => RELABEL[k] ?? k;
  c.items.forEach((x) => {
    x.subtype = nw(x.subtype); x.flags.forEach((f) => (f.text = nw(f.text)));
    if (x.drive?.cause && !x.drive.points) x.drive.cause_label = OLD_CAUSE[x.drive.cause] ?? x.drive.cause_label;
    const s = x.software; if (!s) return;
    s.label = rl(s.label); s.strength_label = rl(s.strength_label);
    if (s.initiator && noReason(s.initiator)) s.reasons = s.reasons.filter((r) => !/^Reason given: /.test(r));
  });
  if (c.trigger_labels) c.trigger_labels = Object.fromEntries(Object.entries(c.trigger_labels).map(([k, v]) => [k, rl(v)]));
  Object.entries(c.hard_breakdown || {}).forEach(([k, v]) => (hb[nw(k)] = (hb[nw(k)] || 0) + v));
  c.hard_breakdown = hb;
  return c;
}
async function openCase(id) {
  $("#main").innerHTML = '<div class="loading"><div class="spin"></div>Loading case…</div>';
  try { await teamMark(id); S.c = upgrade(await api(`/api/cases/${encodeURIComponent(id)}`)); S.tab = "overview"; S.filter = "all"; S.v = {}; S.tl = null; renderCase(); loadCases(); watchWords(); }
  catch (e) { toast(e.message); renderHome(); }
}
function renderCase() {
  const c = S.c; if (!c) return renderHome();
  document.title = `${c.case_name} · LENS`;
  const n = c.counts, integ = c.integrity;
  const dq = integ.missing_channels.length + integ.record_gaps.length + integ.clears.length + integ.time_changes.length +
    integ.unreadable_files.length + integ.clock_backwards.length + (integ.other_computers || []).length + (integ.time_fixes || []).length +
    (integ.filtered ? 1 : 0) + (integ.cut_files || []).length + (integ.boot_check?.off || []).length;
  const tabs = [["overview", "Overview"], ["timeline", "Timeline"], ["cycles", "Power cycles", c.items.length],
    ["drive", "Drive", stProblems(c)], ["software", "Apps & updates", n.software_events],
    ["quality", "Data quality", dq, dq > 0], ["refs", "References"]];
  $("#main").innerHTML = `
    <div class="case-head">
      <div class="ch-t"><div class="cn" id="cn"></div>
        <div class="meta">
          <span>${ICON.pc}${esc(c.computer || "unknown host")}</span>
          <span>${ICON.cal}${fmt(c.coverage.start, false)} → ${fmt(c.coverage.end, false)} <span class="muted">(${tzLabel()})</span></span>
          <span>${ICON.list}${c.event_count.toLocaleString()} events · ${c.sources.length} file${c.sources.length === 1 ? "" : "s"}</span>
          <span>${ICON.clock}analyzed ${fmt(c.generated, false)}${c.owner?.name && Auth.team() ? ` by ${esc(c.owner.name)}` : ""}</span>
          <span id="words" role="status"></span>
        </div></div>
      <div class="row">
        ${S.tab === "overview" ? `<button class="btn" id="againBtn" title="The same logs once more, with today's rules. The answers to its power cycles stay">${ICON.redo}<span>Analyse again</span></button>` : ""}
        <button class="btn" id="expBtn" title="PDF, HTML, Excel, CSV or JSON - all power cycles or the ones you choose">${ICON.dl} Export</button>
        ${teamMayDelete(c) ? `<button class="btn danger" id="delBtn" title="Delete case" aria-label="Delete case">${ICON.trash}</button>` : ""}
      </div>
    </div>
    <div class="tabs" role="tablist" aria-label="Case">${tabs.map(([k, l, b, w]) => `<button class="tab ${S.tab === k ? "active" : ""}" role="tab" id="tab-${k}" aria-controls="tabBody" aria-selected="${S.tab === k}" tabindex="${S.tab === k ? 0 : -1}" data-tab="${k}">${l}${b != null ? ` <span class="badge ${w ? "warn" : ""}">${b.toLocaleString()}</span>` : ""}</button>`).join("")}</div>
    <div id="tabBody" role="tabpanel" aria-labelledby="tab-${S.tab}"></div>`;
  $("#main").classList.replace("homebg", "pulsebg") || $("#main").classList.add("pulsebg");   // the faint pulse right of the tabs, on every tab
  $$(".tab").forEach((t) => (t.onclick = () => { S.tab = t.dataset.tab; renderCase(); }));
  $(".tabs").onkeydown = (e) => {   // ← → along the tabs, as a tab list does
    const i = tabs.findIndex(([k]) => k === S.tab), n = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: tabs.length - 1 }[e.key];
    if (n === undefined) return;
    e.preventDefault(); e.stopPropagation(); S.tab = tabs[(n + tabs.length) % tabs.length][0]; renderCase(); $(`#tab-${S.tab}`).focus();
  };
  nameShow(); drawWords(); againShow();
  $("#againBtn")?.addEventListener("click", (e) => again(e.currentTarget, "Analysed again"));
  $("#expBtn").onclick = () => openExport();
  const del = $("#delBtn");
  if (del) del.onclick = async () => {
    if (!del.dataset.armed) { del.dataset.armed = "1"; del.innerHTML = `${ICON.trash} Confirm delete`; setTimeout(() => { if (del.isConnected) { delete del.dataset.armed; del.innerHTML = ICON.trash; } }, 3000); return; }
    await api(`/api/cases/${encodeURIComponent(c.id)}`, { method: "DELETE" }); toast("Case deleted"); renderHome();
  };
  closeRefPop();
  ({ overview: tabOverview, timeline: tabTimeline, cycles: tabCycles, drive: tabDrive, software: tabSoftware, quality: tabQuality, refs: tabRefs })[S.tab]();
}

/* ------------------------------------------------------------------ the case's name
   On the Overview who analysed the case can change it, where it stands: a case analysed without a name has its PC's */
const mayRename = (c) => !Auth.team() || (c.owner ? teamMineOf(c) : teamAdmin());
function nameShow() {
  const c = S.c, el = $("#cn"); if (!el || $("#cnForm")) return;      // (not while it is being typed)
  document.title = `${c.case_name} · LENS`;
  el.innerHTML = `<h1>${esc(c.case_name)}</h1>${S.tab === "overview" && mayRename(c) ? `<button class="cn-b" id="cnEdit" title="Change the name" aria-label="Change the name of the case">${ICON.pen}</button>` : ""}`;
  $("#cnEdit")?.addEventListener("click", () => nameEdit());
}
function nameEdit(typed) {
  const c = S.c, el = $("#cn"); if (!el) return;
  el.innerHTML = `<form class="cn-f" id="cnForm"><span class="cn-w"><input type="text" id="cnIn" maxlength="120" aria-label="Name of the case" placeholder="${esc(c.computer || "Name")}" autocomplete="off" spellcheck="false"></span>
    <button class="cn-b ok" type="submit" title="Save (Enter)" aria-label="Save the name">${ICON.check}</button><button class="cn-b" type="button" id="cnX" title="Cancel (Esc)" aria-label="Cancel">${ICON.x}</button></form>`;
  const f = $("#cnForm"), i = $("#cnIn"), fit = () => { i.parentNode.dataset.v = i.value || i.placeholder; };      // as wide as what is typed
  const close = (back) => { f.remove(); nameShow(); if (back) $("#cnEdit")?.focus(); };
  i.value = typed ?? c.case_name; fit(); i.focus(); if (typed == null) i.select();
  i.oninput = fit;
  $("#cnX").onclick = () => close(true);
  f.onkeydown = (e) => {      // a key that ends a Korean word being typed neither saves nor cancels
    if (e.isComposing || e.keyCode === 229) { if (e.key === "Enter") e.preventDefault(); return; }
    if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); close(true); }
  };
  f.onsubmit = async (e) => {
    e.preventDefault();
    if (f.dataset.busy) return;
    if (i.value.trim() === c.case_name) return close(true);
    f.dataset.busy = "1"; i.readOnly = true;
    try {
      const r = await api(`/api/cases/${encodeURIComponent(c.id)}/rename`, { method: "POST", body: JSON.stringify({ name: i.value }) });
      c.case_name = r.name;
      if (S.c === c && f.isConnected) close(true); else if (S.c?.id === c.id) { S.c.case_name = r.name; nameShow(); }
      loadCases(); toast("Name changed");
    } catch (x) { toast(x.message); delete f.dataset.busy; i.readOnly = false; if (f.isConnected) i.focus(); }
  };
}

/* ------------------------------------------------------------------ Windows' own words for the events
   They come after the case is open (lens/messages.py): wording every event is what takes Windows minutes, and no verdict
   needs it. The header says how far it is; once done, lists already on screen read them */
function watchWords() {
  clearTimeout(S.wordsT);
  const cid = S.c?.id; if (!cid) return;
  api(`/api/cases/${encodeURIComponent(cid)}/messages`).then((st) => {
    if (S.c?.id !== cid) return;
    const was = S.words?.cid === cid ? S.words.state : null;
    S.words = { cid, ...st }; drawWords();
    if (["todo", "reading"].includes(st.state)) S.wordsT = setTimeout(watchWords, 3000);
    else if (was && was !== st.state) { S.ix = S.ixLoad = S.ids = null; if (["timeline", "refs"].includes(S.tab)) renderCase(); }
  }).catch(() => { /* asked again when the case is opened next */ });
}
function drawWords() {
  const el = $("#words"), st = S.words; if (!el) return;
  const on = st?.cid === S.c.id && ["todo", "reading"].includes(st.state);
  el.innerHTML = on ? `<i class="spin ai-sp"></i>adding Windows' wording${st.files ? `: log ${Math.min(st.n + 1, st.files)} of ${st.files}` : ""}` : "";
  el.title = on ? "The verdicts are complete. What Windows says of each event is still being read, in the background" : "";
}

/* ------------------------------------------------------------------ overview */
/* the case in a few bullets: what failed, what was logged before it, the drive. Counted from the analysis
   (lens/brief.py), so it is there without the AI; what the AI makes of it is the last row (decisions.js) */
async function loadBrief() {
  const c = S.c, key = `${c.id}|${c.generated}`;
  if (S.brief?.key !== key) S.brief = { key, data: await api(`/api/cases/${encodeURIComponent(c.id)}/brief`) };
  return S.brief.data;
}
function briefHtml(b) {
  const pt = (p) => `<li>${aiInline(p.text)}</li>`;
  return `<p class="brf-h">${aiInline(b.headline)}</p>
    <dl class="brf-g">${b.rows.map((r) => `<dt>${esc(r.title)}</dt><dd><ul>${r.points.map(pt).join("")}</ul></dd>`).join("")}<dt><span class="chip ai">${ICON.ai}AI</span></dt><dd id="ovAI"></dd></dl>`;
}
function drawBrief() {
  const box = $("#brf"), at = S.c.id;
  loadBrief().then((b) => { if ($("#brf") === box && S.c?.id === at) { put(box, briefHtml(b)); ovSummary(); } })
    .catch((e) => { if ($("#brf") === box) put(box, `<div class="muted small">The summary could not be read: ${esc(e.message)}</div>`); });
  box.onclick = (e) => {
    const a = e.target.closest("a.cyc"); if (a) openDetail(a.dataset.id);
  };
}
/* an engineer answered, or named an issue: the bullets say so too. What is there stays until something else is to be said */
function briefAgain() { S.brief = null; OVS.ask = true; if ($("#brf")) drawBrief(); }
/* drawn only when it differs from what is there: no flicker, and a selection or a click under way stays */
function put(box, html) { if (box.shows !== html) { box.innerHTML = html; box.shows = html; } }
/* from before every event was compared, issues had names, and scores their reasons; or, where a power cycle failed, from before the days
   ahead of a failure were read: the analysis notes its settings, and an earlier one had no days_before */
const oldCase = (c) => c.items.length > 0 && (!c.compared || !("days_before" in (c.settings || {})) && c.items.some((x) => x.claim));
/* the same logs through today's rules, into the same case (its AI reviews and engineers' answers stay), with the drive window it was
   analysed with. It goes on while another tab or case is looked at: the header's button says so, and a second click starts no second one */
const AGAIN = new Map();      // case ID -> what is being done
function againShow() {
  const b = $("#againBtn"); if (!b || !S.c) return;
  const now = AGAIN.get(S.c.id);
  b.disabled = !!now;
  b.innerHTML = now ? `<i class="spin ai-sp"></i><span>${esc(now)}</span>` : `${ICON.redo}<span>Analyse again</span>`;
}
/* how far the case is that is analysed again, in the lens. It only shows what LENS notes anyway, and waits for nothing: it goes with the
   answer, the new result already under it. job: asked how far it is (LENS for one person); without one it is told (set). stop: Cancel */
function againView({ job, stop }) {
  const t0 = Date.now();
  let st = { step: "start" }, pct = 0, asking = false, stopping = false;
  const lens = lensOver("The case is being analysed again", () => { stopping = true; paint(); stop(); });      // in the background, the header's button says that it goes on
  const paint = () => {
    pct = progPct(st, pct);
    lens.show(stopping && st.step !== "done" ? ["Stopping", "at the next check"] : progWords(st), (PROG[st.step] || PROG.start)[0], pct, t0);
  };
  const poll = async () => {
    if (asking || !job) return;
    asking = true;
    try { const s = await api(`/api/progress/${encodeURIComponent(job)}`); if (s?.step && st.step !== "done") st = s; } catch { /* not started yet, or just finished */ } finally { asking = false; }
  };
  const timer = setInterval(() => { if (!lens.open()) return clearInterval(timer); poll(); paint(); }, 250);
  paint();
  return { set(s) { if (s?.step) { st = s; paint(); } }, open: lens.open, close: lens.close };
}
async function again(a, said) {
  const { id, case_name: name, settings } = S.c, link = a.id !== "againBtn", was = a.textContent, w = settings?.drive_window_s;
  if (AGAIN.has(id)) { toast("This case is being analysed again already"); return false; }
  const say = (t) => { AGAIN.set(id, t); againShow(); if (link) { a.textContent = t; a.style.pointerEvents = "none"; } };
  const end = () => { AGAIN.delete(id); againShow(); if (link) { a.textContent = was; a.style.pointerEvents = ""; } };
  const job = crypto.randomUUID?.() || `${Date.now().toString(36)}-again`;
  say("Analysing…");
  const asked = api(`/api/cases/${encodeURIComponent(id)}/reanalyze`, { method: "POST", body: JSON.stringify({ job, settings: w ? { drive_window_s: w } : {} }) });      // first the work, then the picture
  const view = againView({ job: Auth.team() ? null : job, stop: () => api(`/api/progress/${encodeURIComponent(job)}/cancel`, { method: "POST" }).catch(() => { /* it finished meanwhile */ }) });
  try {
    const r = await asked;
    if (r.queued) await teamFollow(r.job, (s) => { say(s.step === "queued" ? "Waiting for its turn…" : "Analysing…"); view.set(s); }, () => (view.open() ? 250 : 600));
    end(); view.set({ step: "done", events: r.event_count, power_cycles: r.counts?.power_cycles, sleeps: (r.items?.length ?? 0) - (r.counts?.power_cycles ?? 0) });
    if (S.c?.id !== id) { loadCases(); toast(`${name}: ${said[0].toLowerCase()}${said.slice(1)}`); return true; }
    const typed = $("#cnIn")?.value;                    // a name being typed meanwhile is not lost
    toast(said); closeDrawer(); await openCase(id); view.close();
    if (typed != null && S.c?.id === id) nameEdit(typed);
    return true;
  } catch (e) { end(); toast(e.message); return false; } finally { view.close(); }
}
function tabOverview() {
  const c = S.c, n = c.counts;
  const tiles = [["shutdown", n.shutdown, "Normal shutdowns"], ["restart", n.restart, "Restarts"], ["hard", n.hard, "Hard shutdowns"],
    ["sleep", n.sleep + n.hibernate + n.modern_standby, "Sleep / hibernate"], ["unknown", n.unknown, "Undetermined"]];
  const hb = Object.entries(c.hard_breakdown).sort((a, b) => b[1] - a[1]);
  const maxHb = Math.max(1, ...hb.map((x) => x[1]));
  const t0 = c.coverage.start_ts, t1 = c.coverage.end_ts, span = Math.max(1, t1 - t0);
  const st = Object.entries(c.storage_counts).sort((a, b) => b[1] - a[1]).slice(0, 6);
  const maxSt = Math.max(1, ...st.map((x) => x[1])), nSt = stProblems(c), nStAll = c.storage_events.length;
  const sb = Object.entries(c.software_breakdown || {}).sort((a, b) => b[1] - a[1]);
  const maxSb = Math.max(1, ...sb.map((x) => x[1]));
  const swc = Object.entries(c.software_counts || {}).sort((a, b) => b[1] - a[1]).slice(0, 6);
  const maxSw = Math.max(1, ...swc.map((x) => x[1]));
  const disk = c.disks.find((d) => d.highlight) || c.disks[0];
  const rerun = '<div class="muted">Re-run the analysis to get this for the case.</div>';
  /* counts and summaries only: what drove each power cycle is in the Power cycles tab */
  $("#tabBody").innerHTML = `
    <div class="tiles">${tiles.map(([k, v, l]) => `
      <div class="card tile" data-f="${k}" style="--c:${TYPES[k].color}"><div class="v">${v.toLocaleString()}</div><div class="l">${l}</div></div>`).join("")}</div>
    ${oldCase(c) ? `<div class="flagbox info oldc">${ICON.info}<span>An earlier LENS analysed this case. <a data-again="1">Analyse it again</a> for today's rules: ${c.compared ? "they find more signs before a failure" : "issues by name, any event that goes with the failures, and the reason behind every score"}.</span></div>` : ""}
    <div class="card brf" id="brf" aria-label="Case summary"><div class="muted small">Reading the verdicts…</div></div>
    <div class="grid g2" id="ovMore">
      <div class="card"><div class="card-h"><h3>Hard shutdowns by kind</h3><span class="muted small">${n.hard} total</span></div>
        <div class="card-b">${hb.length ? `<div class="scrl">${hb.map(([k, v]) => `<div class="hbar"><span>${esc(k)}</span><div class="track"><b style="width:${(v / maxHb) * 100}%;background:var(--bad)"></b></div><span class="n">${v}</span></div>`).join("")}</div>`
          : '<div class="muted">No hard shutdowns found.</div>'}</div></div>
      <div class="card"><div class="card-h"><h3>Triggers</h3><span class="muted small">${n.software === undefined ? "" : `${n.software} by software, not a person`}</span></div>
        <div class="card-b">${c.software_breakdown === undefined ? rerun : sb.length ? `<div class="scrl">${sb.map(([k, v]) => `<div class="hbar trig" data-sw="${esc(k)}" title="Show these power cycles"><span>${esc(swLabel(k))}</span><div class="track"><b style="width:${(v / maxSb) * 100}%;background:${["none", "unknown", "not_logged"].includes(k) ? "var(--grey)" : k === "user" ? "var(--ok)" : "var(--accent)"}"></b></div><span class="n">${v}</span></div>`).join("")}</div>`
          : '<div class="muted">No power cycles found.</div>'}</div></div>
      <div class="card"><div class="card-h"><h3>Storage events</h3><span class="muted small">${nSt} warning/error events${nSt < nStAll ? ` · ${(nStAll - nSt).toLocaleString()} normal activity` : ""}</span></div>
        <div class="card-b">${st.length ? st.map(([k, v]) => `<div class="hbar"><span>${esc(k)}</span><div class="track"><b style="width:${(v / maxSt) * 100}%;background:var(--warn)"></b></div><span class="n">${v}</span></div>`).join("")
          : '<div class="muted">No storage warnings or errors logged.</div>'}
          ${n.hl_events !== undefined && nSt ? `<div class="muted small" style="margin-top:10px"><span class="chip sam">${esc(HV())}</span> ${n.hl_events} of ${nSt} warning / error events are on the ${esc(HV())} drive</div>` : ""}
          ${disk ? `<div class="muted small" style="margin-top:12px">Drive: <b style="color:var(--ink)">${esc(disk.Model || "")}</b>${disk.highlight ? ` <span class="chip sam">${esc(HV())}</span>` : ""} · FW ${esc(disk.Revision || disk.FirmwareRevision || "?")} · SN ${esc(disk.SerialNumber || "?")}${c.disks.length > 1 ? ` · +${c.disks.length - 1} more` : ""}</div>` : ""}
        </div></div>
      <div class="card"><div class="card-h"><h3>Apps &amp; updates</h3><span class="muted small">${n.software_events === undefined ? "" : `${n.software_events} crash / hang / failure / restart events`}</span></div>
        <div class="card-b">${c.software_counts === undefined ? rerun : swc.length ? swc.map(([k, v]) => `<div class="hbar"><span>${esc(k)}</span><div class="track"><b style="width:${(v / maxSw) * 100}%;background:var(--purple)"></b></div><span class="n">${v}</span></div>`).join("")
          : `<div class="muted">No app crashes or hangs, failed updates or service failures logged${(c.channels || []).some((ch) => ch.kind === "application") ? "" : " (no Application log in this case)"}.</div>`}</div></div>
      <div class="card span2"><div class="card-h"><h3>Log coverage</h3><span class="muted small">${fmt(c.coverage.start, false)} → ${fmt(c.coverage.end, false)} (${tzLabel()})</span></div>
        <div class="card-b"><div class="covs">${c.channels.filter((ch) => ch.kind !== "other" || ch.events > 0).map((ch) => `
          <div class="cov" data-ch="${esc(ch.channel)}" title="${esc(`${ch.channel}: ${fmt(ch.start, false)} → ${fmt(ch.end, false)}`)}"><div class="cov-l"><span>${esc(shortChan(ch.channel))}</span><span class="muted">${ch.events.toLocaleString()}</span></div>
          <div class="track"><b class="${ch.kind}" style="left:${((ch.start_ts - t0) / span) * 100}%;width:${Math.max(0.6, ((ch.end_ts - ch.start_ts) / span) * 100)}%"></b></div></div>`).join("")}</div>
          <div class="cov-d" id="covD"></div>
          ${c.integrity.missing_channels.length ? `<div class="flagbox warn" style="margin-top:10px">${ICON.warn}<span>Missing: ${esc(c.integrity.missing_channels.join(", "))} log — related checks are limited.</span></div>` : ""}
          ${(c.integrity.other_computers || []).length ? `<div class="flagbox warn" style="margin-top:10px">${ICON.warn}<span>Logs from another PC (${esc(c.integrity.other_computers.map((o) => o.computer).join(", "))}) were left out — analyse each PC on its own.</span></div>` : ""}
        </div></div>
    </div>`;
  $$(".tile").forEach((t) => (t.onclick = () => { S.filter = t.dataset.f; S.tab = "cycles"; renderCase(); }));
  $("[data-again]")?.addEventListener("click", (e) => again(e.currentTarget, "Analysed again with today's rules"));
  $$(".hbar.trig").forEach((t) => (t.onclick = () => { S.filter = "sw:" + t.dataset.sw; S.tab = "cycles"; renderCase(); }));
  /* a click on a log shows when it starts and ends; a second click hides it */
  const covDates = () => {
    const ch = c.channels.find((x) => x.channel === S.v.cov);
    $$(".cov").forEach((x) => x.classList.toggle("on", x.dataset.ch === S.v.cov));
    $("#covD").innerHTML = !ch ? "" : ch.start ? `<b>${esc(shortChan(ch.channel))}</b> from <b>${fmt(ch.start)}</b> to <b>${fmt(ch.end)}</b> (${tzLabel()}) · ${fmtDur(ch.end_ts - ch.start_ts)}`
      : `<b>${esc(shortChan(ch.channel))}</b>: no events`;
  };
  $$(".cov").forEach((x) => (x.onclick = () => { S.v.cov = S.v.cov === x.dataset.ch ? null : x.dataset.ch; covDates(); }));
  covDates();
  drawBrief();
}
function shortChan(ch) {
  return ch.replace("Microsoft-Windows-", "").replace("Storage-Storport/Operational", "Storport").replace("Storage-Storport/Health", "Storport health")
    .replace("/Diagnostic", " (diag)");
}

/* ------------------------------------------------------------------ power cycles */
const winEvents = (x) => [...(x?.before?.events || []), ...(x?.after?.events || [])];
/* drive warnings and errors in the whole case: storage_counts counts every one (a case analysed before 7 Dec 2026 kept
   at most 5,000 storage events) */
const stProblems = (c) => (c.storage_counts ? Object.values(c.storage_counts).reduce((a, b) => a + b, 0) : c.storage_events.filter((e) => e.state !== "info").length);
/* what a search looks through, worked out once per power cycle */
function cycleQ(it) {
  if (!it._q) {
    const s = it.software || {};
    it._q = { eids: [...it.evidence_found, ...winEvents(it.drive), ...winEvents(s)].map((e) => e.eid),
      text: `${it.id} ${it.type} ${it.subtype} ${it.drive?.state} ${it.drive?.cause_label ?? ""} ${it.drive?.effect_label ?? ""} ${it.drive?.highlight_label ?? ""} ${s.label ?? ""} ${s.initiator?.process ?? ""} ${(s.reasons || []).join(" ")} ${it.flags.map((f) => f.text).join(" ")}` };
  }
  return it._q;
}
function filtered() {
  const m = matcher(S.v.cyQ);
  const sw = S.filter.startsWith("sw:") ? S.filter.slice(3) : null;
  return S.c.items.filter((it) => {
    if (S.filter === "drive" && !isSuspect(it)) return false;
    if (S.filter === "effect" && !hitAfter(it)) return false;
    if (S.filter === "samsung" && !hlCycle(it)) return false;
    if (S.filter === "software" && !isSoftware(it)) return false;
    if (sw !== null && (it.type === "sleep" || it.software?.trigger !== sw)) return false;
    if (sw === null && !["all", "drive", "effect", "samsung", "software"].includes(S.filter) && it.type !== S.filter) return false;
    if (!m) return true;
    const q = cycleQ(it);
    return m(q.eids, q.text);
  });
}
function tabCycles() {
  const n = S.c.counts;
  /* the row: the kinds of power cycle; the rest - the Samsung drive's among them - sit under More, so the row stays
     short; the button names the one in use */
  const main = [["all", "All", S.c.items.length], ["shutdown", "Shutdown", n.shutdown], ["restart", "Restart", n.restart],
    ["hard", "Hard", n.hard], ["sleep", "Sleep", n.sleep + n.hibernate + n.modern_standby]];
  const more = [["unknown", "Undetermined", n.unknown],
    ["drive", "Drive problems", (n.drive_likely ?? 0) + (n.drive_possible ?? 0)],
    ...(n.hl_cycles !== undefined ? [["samsung", `${HV()} drive`, n.hl_cycles]] : []), ["effect", "Drive errors after", n.drive_effect ?? 0]];
  if (n.software !== undefined) more.push(["software", "Triggered by software", n.software]);
  if (S.filter.startsWith("sw:")) more.push([S.filter, `Trigger: ${swLabel(S.filter.slice(3))}`, (S.c.software_breakdown || {})[S.filter.slice(3)] || 0]);
  const on = more.find(([k]) => k === S.filter);
  $("#tabBody").innerHTML = `
    <div class="row" style="margin-bottom:12px">
      ${main.map(([k, l, c]) => `<button class="fchip ${S.filter === k ? "on" : ""}" data-f="${k}">${l}<span class="badge">${c}</span></button>`).join("")}
      <div class="menu" id="cyMore"><button class="fchip ${on ? "on" : ""}">${on ? `${esc(on[1])}<span class="badge">${on[2]}</span>` : "More"} ▾</button>
        <div class="menu-pop">${more.map(([k, l, c]) => `<a data-f="${k}" class="${S.filter === k ? "on" : ""}">${esc(l)}<small>${c}</small></a>`).join("")}</div></div>
      <div class="row tools"><span class="muted small" id="cyN"></span>
        <label class="muted small">Sort <select id="cySort">${CY_SORT.map(([v, l]) => `<option value="${v}">${l}</option>`).join("")}</select></label>${searchBox("cyQ")}</div>
    </div>
    <div class="card"><div class="tbl-wrap" style="max-height:calc(100vh - 290px)"><table class="t" id="cyc"></table></div></div>`;
  $$(".fchip[data-f], #cyMore a").forEach((b) => (b.onclick = () => { S.filter = b.dataset.f; tabCycles(); }));
  const menu = $("#cyMore");
  menu.querySelector(".fchip").onclick = (e) => {
    e.stopPropagation();
    if (menu.classList.toggle("open")) document.addEventListener("click", () => menu.classList.remove("open"), { once: true });
  };
  /* the order is kept in this browser, for every case; When and Off for sort too when clicked */
  const so = $("#cySort"), sortBy = (v) => { so.value = v; store.set("cySort", v); drawCycleRows(); };
  so.value = cySort(); so.onchange = () => sortBy(so.value);
  $("#cyc").onclick = (ev) => {
    const h = ev.target.closest("th[data-sort]");
    if (h) return sortBy(h.dataset.sort === "time" ? (cySort() === "earliest" ? "latest" : "earliest") : "off");
    const r = ev.target.closest("tr.click"); if (r) openDetail(r.dataset.id);
  };
  bind(["cyQ"], drawCycleRows);
  drawCycleRows();
}
const CY_SORT = [["latest", "Latest first"], ["earliest", "Earliest first"], ["off", "Longest off"]];
const cySort = () => { const v = store.get("cySort", "earliest"); return CY_SORT.some(([k]) => k === v) ? v : "earliest"; };
/* how long it was off: a sleep's length, else last sign of life to the next boot - the Off for column */
const offFor = (it) => (it.type === "sleep" ? it.duration_s : it.gap_s) ?? -1;
/* the rows by their start, as the When column shows it: one from before the log begins is the first; Longest off keeps that order among
   equals and puts the unknown last */
function sortCycles(rows, by) {
  const at = (it) => tsOf(startOf(it)) ?? (it.type === "sleep" ? it.time_ts : -Infinity);
  rows.sort((a, b) => { const x = at(a), y = at(b); return x < y ? -1 : x > y ? 1 : 0; });
  if (by === "latest") return rows.reverse();
  if (by === "off") return rows.sort((a, b) => offFor(b) - offFor(a));
  return rows;
}
/* the strongest lead, in one cell: for a hard or undetermined power cycle the drive (else the software), for an orderly
   one who asked for it (the account it ran under is in the panel). Both leads and their strength are in the tooltip */
function causeCell(it) {
  const d = it.drive || {}, s = it.software || {}, quiet = (t) => `<span class="muted small">${esc(t || "—")}</span>`;
  if (it.type === "sleep") return quiet("—");
  const drive = ["likely", "possible"].includes(d.cause) ? `<span class="chip ${CAUSE_CLS[d.cause]}">${esc(d.cause_label)}</span>`
    + (isHl(d.highlight) ? hlChip({ ...d, highlight_label: HV() }) : "") : "";
  const sw = SW_CLS[s.strength] ? `<span class="chip ${SW_CLS[s.strength]}">${esc(s.label)}</span>` : "";
  return it.type === "hard" || it.type === "unknown" ? drive || sw || quiet(d.cause_label) : sw || quiet(s.label);
}
function causeTip(it) {
  const d = it.drive || {}, s = it.software || {}, out = [];
  if (it.type !== "sleep") out.push(`Drive: ${d.cause_label ?? "—"}`, `Trigger: ${s.label ?? "—"}${SW_CLS[s.strength] ? ` · ${s.strength_label}` : ""}`);
  if (["errors", "missing", "warnings"].includes(d.effect)) out.push(d.effect_label);
  if (isHl(d.highlight)) out.push(`On the ${HV()} drive${d.highlight === "yes" ? "" : ": the events name no drive, and it is the only one in the log"}`);   // the teal stripe
  return out.join("\n");
}
/* reasons as running text: one sentence each */
const sentences = (rs) => rs.map((r) => { const t = r.trim(); return /[.!?]$/.test(t) ? t : `${t}.`; }).join(" ");
/* what happened, in words: for a hard shutdown how it ended, for a sleep its kind and what woke it, and for an orderly
   shutdown or restart its kind, who asked for it (User32 1074) and the reason given. The account stays in the panel */
function whatText(it) {
  const kind = it.subtype !== TYPES[it.type]?.short ? it.subtype : "";   // a bare "Restart" would repeat the chip
  if (!["shutdown", "restart"].includes(it.type) || !it.software) return [kind, it.wake_source && `woke by ${it.wake_source}`].filter(Boolean).join(" · ");
  const init = it.software.initiator;
  const s = [kind, init ? `requested by ${init.process || "an unnamed process"}` : "no request logged (no 1074)", init && reasonSaid(init)].filter(Boolean).join(" · ");
  return s[0].toUpperCase() + s.slice(1);
}
/* a 1074 that gives no reason: Other: Other or Other: None (shutdown.exe without /d sends 0x800000FF) */
const noReason = (init) => /^Other: (Other|None) /.test(init.reason_decoded || "")
  || (!init.reason_decoded && /^Other \((un)?planned\)$/i.test((init.reason || "").trim()));
/* the reason a 1074 gives, if it gives one: Windows' own title, or the decoded code where Windows has none ("No title
   for this reason could be found") */
function reasonSaid(init) {
  if (noReason(init)) return "";
  const win = (init.reason || "").trim(), dec = init.reason_decoded || "";
  return win && !/no title/i.test(win) ? win : dec;
}
/* the panel's Reason row: Windows' words with the code, none when it gives no reason */
const reasonShown = (init) => (noReason(init) ? "" : init.reason_text);
/* one line a row: the type with its detail (cut short, whole in the tooltip), the strongest lead, warnings as one mark */
function cycleRow(it) {
  const warns = it.flags.filter((x) => x.severity === "warn").map((x) => x.text);
  const what = whatText(it), note = it.software?.initiator?.comment;
  return `<tr class="click ${S.selected === it.id ? "sel" : ""} ${hlCycle(it) ? "samrow" : ""}" data-id="${it.id}">
    <td class="mono">${it.id}${warns.length ? `<span class="flagdot" title="${esc(warns.join("\n"))}">${ICON.warn}</span>` : ""}</td>
    <td>${startOf(it) || it.type === "sleep" ? fmt(startOf(it)) : `<span class="muted small">${EARLY}</span>`}</td>
    <td class="what" title="${esc(what + (note ? `\n${note}` : ""))}"><div class="cy-w">${chip(it.type)}<span>${esc(what)}</span></div></td>
    <td>${esc(it.type === "sleep" ? it.duration : it.gap)}</td>
    <td title="${esc(causeTip(it))}"><span class="chips">${causeCell(it)}</span></td>
    <td title="${esc(confTip(it))}"><div class="cy-c">${it.confidence ? confBar(it.confidence) : "—"}<span class="muted small">${esc(it.confidence_short || "")}</span></div></td></tr>`;
}
/* why the score is what it is, in the tooltip; the panel shows the same as a list */
const confTip = (it) => (it.confidence_why ? [it.confidence_ok, ...it.confidence_why.map((w) => (it.confidence ? `−${w.points}: ${w.text}` : w.text))].filter(Boolean).join("\n") : "");
function drawCycleRows() {
  const by = cySort(), rows = sortCycles(filtered(), by);
  const mark = (on, up) => (on ? `<i class="srt">${up ? "↑" : "↓"}</i>` : "");
  $("#cyN").textContent = matcher(S.v.cyQ) ? `${rows.length.toLocaleString()} found` : "";
  pageRows($("#cyc"), `<thead><tr><th>ID</th><th data-sort="time" title="When the PC was started, or went to sleep. Click to sort">When (${tzLabel()})${mark(by !== "off", by === "earliest")}</th><th>What happened</th>
    <th data-sort="off" title="Longest off first">Off for${mark(by === "off")}</th><th>Logged before it</th><th>Confidence, and why</th></tr></thead>`,
    rows, cycleRow, "Nothing matches this filter.");
}

/* ------------------------------------------------------------------ detail drawer */
/* what lies over the page (the panel, a dialog): the keyboard stays in the top one, and goes back to where it was after */
const layers = [];
function layer(el, on) {
  const at = layers.findIndex((l) => l.el === el); let was = null;
  if (on === at >= 0) return;
  if (on) layers.push({ el, was: document.activeElement }); else [{ was }] = layers.splice(at, 1);
  const top = layers[layers.length - 1]?.el;
  $$("#drawer, #dlg").forEach((x) => (x.inert = x !== top));
  $$(".topbar, .layout").forEach((x) => (x.inert = !!top));
  if (on) el.querySelector(".dr-close")?.focus({ preventScroll: true }); else if (was?.isConnected) was.focus({ preventScroll: true });
}
function openDrawer(html) {
  const d = $("#drawer"); d.innerHTML = html; d.classList.add("open");
  $("#drawerBack").classList.add("open"); d.querySelector(".dr-close")?.addEventListener("click", closeDrawer);
  d.setAttribute("aria-label", d.querySelector("h2")?.textContent || "Details"); layer(d, true);
}
function closeDrawer() {
  $("#drawer").classList.remove("open"); $("#drawerBack").classList.remove("open"); layer($("#drawer"), false);
  S.selected = null; $$("#cyc tr.sel").forEach((r) => r.classList.remove("sel"));
}
/* one event in a before / after list; a click shows its data */
const evRow = (e, body, chips, cls = "") => `<div class="wrow ${e.state === "info" ? "info" : cls}" data-idx="${e.idx}" title="Click for the full event data">
    <span class="off mono" title="${fmt(e.time)}">${fmtOff(e.offset_s) || fmt(e.time).slice(11)}</span><span class="mono">${eidTag(e.eid, e.provider)}</span>
    <div class="wx"><div>${esc(e.label)} <span class="muted">· ${esc(e.provider.replace("Microsoft-Windows-", ""))}</span></div>${body}</div>
    <span class="chips">${chips}</span></div><pre class="data" hidden></pre>`;
const driveRow = (e) => evRow(e, (e.fields ? `<div class="wf mono one">${esc(e.fields)}</div>` : "") + devLine(e), devBadge(e) + stateChip(e.state), isHl(e.hl) ? "sam" : "");
const swRow = (e) => evRow(e, e.subject || e.detail ? `<div class="wf">${esc([e.subject, e.detail].filter(Boolean).join(" · "))}</div>` : "", stateChip(e.state));
const rowText = (e) => `${e.label} ${e.provider} ${e.subject || ""} ${e.detail || ""} ${e.fields || ""} ${e.dev || ""}`;
/* where an app / update list starts (on) or ends: the power cycle before / after it, or the end of the log */
function edge(id, on) {
  const x = id && S.c.items.find((i) => i.id === id);
  if (!x) return on ? "the start of the log" : "the end of the log";
  return `${cycLink(x, x.id)} ${x.type === "sleep" ? (on ? "wake" : "sleep") : on ? "boot" : "power-off"}`;
}
function openDetail(id) {
  const it = S.c.items.find((x) => x.id === id); if (!it) return;
  S.selected = id; $$("#cyc tr").forEach((r) => r.classList.toggle("sel", r.dataset.id === id));
  const isSleep = it.type === "sleep";
  /* in the order it happened: the PC was started, and it went off (or slept) */
  const started = ["Started", it.start_time ? fmt(it.start_time) : EARLY];
  const kv = isSleep
    ? [started, ["Asleep from", fmt(it.time)], ["Woke at", fmt(it.end)], ["Duration", it.duration], ["Wake source", it.wake_source || "—"], ["Kind", it.subtype]]
    : [started, ["Went off", offOn(it)[0] == null ? EARLY : fmt(it.time)],
       it.type === "hard" && it.off_basis && ["Time known from", it.off_basis === "heartbeat" ? "event 6008, the last time Windows noted it was running" : "the last event logged before it went off"],
       ["Off for", it.gap === "?" ? "not in the log" : it.gap], ["Boot type", it.boot_type || "not logged"]].filter(Boolean);
  const failed = ["hard", "unknown"].includes(it.type) && offOn(it)[0] != null;
  const [offL, onL] = isSleep ? ["Before sleep", "After wake"] : ["Before power-off", "After boot"];
  /* before / after lists: scroll boxes that open at the end nearest the power cycle - "before" at the bottom, "after" at the top */
  const wins = [];
  const win = (w, o) => {
    const i = wins.push({ w, ...o }) - 1;
    return `<div class="win"><div class="win-h"><span title="${esc(`${fmt(w.from)} → ${fmt(w.to)}`)}"><b>${o.label}</b> · ${o.span}</span>
      <span class="chips"><span class="muted small" data-n="${i}"></span>${o.chip || ""}</span></div>
      <div class="wev" data-w="${i}"></div>${o.note ? `<div class="muted small wnote">${o.note}</div>` : ""}</div>`;
  };
  const d = it.drive || {}, dw = d.window_s ?? S.c.settings.drive_window_s;
  const driveWin = (w, before) => !w ? "" : win(w, { before, row: driveRow, label: before ? offL : onL, span: `${before ? "last" : "first"} ${dw} s`,
    chip: stateChip(w.state), empty: w.state === "no data" ? "No log covers this window." : "No drive events in this window.",
    note: [!w.storport_covered && "Storport log not available for this time", w.total > w.events.length && `Showing the first ${w.events.length} of ${w.total}`].filter(Boolean).join(" · ") });
  const swWin = (w, before) => !w ? "" : win(w, { before, sw: true, row: swRow, label: before ? offL : onL,
    span: !("since" in w || "until" in w) ? `${fmt(w.from)} → ${fmt(w.to)}`   /* analysed before the lists ran cycle to cycle */
      : `${before ? `since ${edge(w.since, true)}` : `until ${edge(w.until, false)}`} · ${fmtDur(before ? tsOf(w.anchor) - tsOf(w.from) : tsOf(w.to) - tsOf(w.anchor))}`,
    empty: "No app, update or service events in this window.", note: w.app_covered ? "" : "No Application log for this time" });
  /* each section: what it comes to, a line each, then the events before and after */
  const points = (rs) => (rs.length ? `<ul class="reasons">${rs.map((r) => `<li>${esc(sentences([r]))}</li>`).join("")}</ul>` : "");
  const driveSec = `<div class="sec"><div class="sec-h"><h4>Drive</h4>${isHl(d.highlight) ? hlChip(d) : ""}</div>
      ${d.cause ? points(d.points || d.reasons || [])
        : '<div class="note" style="margin-bottom:10px">Re-run the analysis to get the drive assessment for this case.</div>'}
      ${driveWin(d.before, true)}${driveWin(d.after, false)}</div>`;
  const sw = it.software, init = sw?.initiator, reason = init ? reasonShown(init) : "";
  const initKv = init ? [["Requested by", init.process || "—"], ["Account", accountText(init)], ["Path", init.path], ["Reason", reason],
    ["Type", init.type], ["Comment", init.comment], ["Logged at", fmt(init.time)]].filter(([, v]) => v) : [];
  /* the analysis leaves out what the request's rows already say: who asked, the reason and the comment */
  const swSaid = (sw?.reasons || []).filter((r) => !(init && (/^(Reason given|Comment): /.test(r) || / requested by /.test(r))));
  const swSec = `<div class="sec"><h4>Apps, updates &amp; services</h4>
      ${sw ? `${isSleep ? "" : `<div class="sw-trig"><span class="muted">Trigger</span>${swChip(sw)}${SW_CLS[sw.strength] ? `<span class="muted small">${esc(sw.strength_label)}</span>` : ""}</div>`}
        ${initKv.length ? `<dl class="kv" style="margin:0 0 10px">${initKv.map(([k, v]) => `<dt>${k}</dt><dd>${esc(v)}</dd>`).join("")}</dl>` : ""}
        ${points(swSaid)}
        ${swWin(sw.before, true)}${swWin(sw.after, false)}`
        : '<div class="note">Re-run the analysis to see the app, update and service events for this case.</div>'}</div>`;
  /* what LENS has no rule for: first any event that goes with the failures (lens/patterns.py), then the warnings and errors that do
     not come as often before normal stops. And the last of each kind that the drive logged in the days before */
  const days = it.days || [], rest = [...(it.issues || []).filter((x) => x.pattern && x.idx != null), ...(it.others || []).filter((x) => x.tells)];
  rest.push(...days.filter((d) => !rest.some((x) => x.idx === d.idx)));
  rest.push(...(it.changes || []));       /* and, for the first failure, what was installed before it */
  const often = (x) => [...new Set([x.counted, days.find((d) => d.idx === x.idx)?.counted])].filter(Boolean).join(" · ");
  const restRow = (x, r) => evRow({ idx: x.idx, eid: x.eid, provider: x.provider, label: x.name, time: r?.time || it.time, offset_s: -x.ago_s, state: LEVEL_STATE[r?.level] || "" },
    `${r?.text && !x.name.includes(r.text) ? `<div class="wf">${esc(r.text)}</div>` : ""}<div class="muted small">${esc(often(x))}</div>`, r ? stateChip(LEVEL_STATE[r.level] || "info") : "");
  const anchor = (it.evidence_found[it.evidence_found.length - 1] || it.evidence_found[0])?.idx;
  openDrawer(`
    <div class="dr-h"><div style="flex:1;min-width:0">
        <div class="row" style="gap:6px">${chip(it.type, TYPES[it.type].label)}<span class="muted small mono">${it.id}</span></div>
        <h2>${esc(it.subtype)}</h2><div class="muted small">${startOf(it) || isSleep ? `${fmt(startOf(it))} ${tzLabel()}` : EARLY}</div></div>
      ${wins.length ? searchBox("drQ", "dr-q") : ""}
      ${failed ? '<button class="btn small" id="drCmp" title="Set it beside a power cycle that passed">Compare</button>' : ""}
      <button class="icon-btn" id="drAI" title="What the AI makes of this ${isSleep ? "sleep" : "power cycle"}" aria-label="AI">${ICON.ai}</button>
      <button class="icon-btn" id="drExp" title="Download everything shown here" aria-label="Download this power cycle">${ICON.dl}</button>
      <button class="icon-btn dr-close" aria-label="Close">${ICON.x}</button></div>
    <div class="dr-b">
      <div class="sec"><dl class="kv">${kv.map(([k, v]) => `<dt>${k}</dt><dd>${esc(v)}</dd>`).join("")}</dl></div>
      <div class="sec" id="aiSec"><div class="aib"><div class="aib-h"><span class="chip ai">AI</span><span class="muted small">Loading…</span></div></div></div>
      ${driveSec}
      ${swSec}
      ${rest.length ? `<div class="sec"><h4>Other events before it</h4><div class="muted small" style="margin:-4px 0 8px">What goes with the failures, warnings LENS has no rule for, and the drive's from earlier. ${it.changes ? "Then what was installed or updated before this first failure. " : ""}If you know one, name it in the AI card.</div>
        <div class="win"><div class="wev" id="restBox">${rest.map((x) => restRow(x)).join("")}</div></div></div>` : ""}
      ${confSec(it)}
      ${it.flags.length ? `<div class="sec"><h4>Flags</h4>${it.flags.map((f) => `<div class="flagbox ${f.severity}">${f.severity === "warn" ? ICON.warn : ICON.info}<span>${esc(f.text)}</span></div>`).join("")}</div>` : ""}
      <div class="sec"><h4>Sequence of events</h4>${it.evidence_found.length ? it.evidence_found.map((e) => `
        <div class="evi"><span class="id eid" data-p="${esc(e.provider)}" title="What does ${e.eid} mean?">${e.eid}</span><div class="x"><b>${esc(e.label)}</b><div>${fmt(e.time)} · ${esc(e.provider)}${e.note ? `<br>${esc(e.note)}` : ""}</div></div>
        <button class="btn ghost small ctx" data-idx="${e.idx}" style="padding:3px 8px">context</button></div>`).join("") : '<div class="muted small">No event shows it: the verdict rests on what is missing.</div>'}
        ${it.evidence_missing.map((m) => `<div class="evi miss"><span class="id">—</span><div class="x"><b>${esc(m)}</b><div>not in the log</div></div></div>`).join("")}
        <div id="rawBox"><button class="btn" id="rawBtn" data-idx="${anchor ?? ""}">${ICON.list} Show every event around this point</button></div></div>
    </div>`);
  $("[data-again]", $("#drawer"))?.addEventListener("click", (e) => again(e.currentTarget, "Analysed again with today's rules"));
  $("#drCmp")?.addEventListener("click", () => openCompare(id));
  const drawer = $("#drawer"), cid = S.c.id, boxes = wins.map((_, i) => $(`.wev[data-w="${i}"]`, drawer));
  $("#drExp").onclick = () => exportOne(id);
  $("#drAI")?.addEventListener("click", () => (typeof aiCycleGo === "function" ? aiCycleGo(id) : null));
  if (typeof aiCycleSec === "function") aiCycleSec(it);
  let q = "";
  const fill = (i, keep = false) => {   // keep: stay on the same rows after more were loaded
    const o = wins[i], box = boxes[i]; if (!box.isConnected) return;
    const m = matcher(q), all = o.w.events, rows = m ? all.filter((e) => m([e.eid], rowText(e))) : all;
    const rest = o.sw && !m ? o.w.total - all.length : 0;
    const end = rest <= 0 ? "" : o.w.loaded ? `<div class="muted small wend">Showing the ${all.length.toLocaleString()} nearest of ${o.w.total.toLocaleString()}</div>`
      : `<button class="wmore" data-more="${i}">Show ${rest.toLocaleString()} ${o.before ? "earlier" : "later"} event${rest > 1 ? "s" : ""}</button>`;
    const list = rows.length ? rows.map(o.row).join("") : end ? "" : `<div class="muted small wend">${m ? "No match." : o.empty}</div>`;
    const fromEnd = box.scrollHeight - box.scrollTop, top = box.scrollTop;
    box.innerHTML = o.before ? end + list : list + end;
    box.scrollTop = o.before ? box.scrollHeight - (keep ? fromEnd : 0) : keep ? top : 0;
    $(`[data-n="${i}"]`, drawer).textContent = m ? `${rows.length} of ${all.length}` : o.w.total ? `${o.w.total.toLocaleString()} event${o.w.total > 1 ? "s" : ""}` : "";
  };
  const loadAll = async (i) => {   // the whole stretch, not just the events nearest the power cycle
    const o = wins[i], w = o.w;
    if (!o.sw || w.loaded || w.events.length >= w.total) return;
    const evs = await api(`/api/cases/${encodeURIComponent(cid)}/events?tag=software&limit=0${o.before ? "&last=1" : ""}&from=${encodeURIComponent(w.from)}&to=${encodeURIComponent(w.to)}`);
    const a = tsOf(w.anchor);
    w.events = evs.map((e) => ({ ...e, offset_s: Math.round((tsOf(e.time) - a) * 10) / 10 }));
    w.loaded = true;
  };
  wins.forEach((_, i) => fill(i));
  if (rest.length) api(`/api/cases/${encodeURIComponent(cid)}/rows?ids=${rest.map((x) => x.idx).join(",")}`).then((rows) => {      // what Windows wrote
    const box = $("#restBox"); if (box) box.innerHTML = rest.map((x) => restRow(x, rows.find((r) => r.idx === x.idx))).join("");
  }).catch(() => { /* the names stay */ });
  $("#drQ")?.addEventListener("input", debounce(async (ev) => {
    q = ev.target.value;
    if (matcher(q)) await Promise.all(wins.map((_, i) => loadAll(i).catch(() => { /* search what is loaded */ })));
    wins.forEach((_, i) => fill(i));
  }));
  $(".dr-b", drawer).addEventListener("click", async (ev) => {
    const more = ev.target.closest("[data-more]");
    if (more) {
      more.disabled = true; more.textContent = "Loading…";
      try { await loadAll(+more.dataset.more); fill(+more.dataset.more, true); } catch (e) { more.textContent = e.message; }
      return;
    }
    const a = ev.target.closest("a.cyc"); if (a) return openDetail(a.dataset.id);
    const r = ev.target.closest(".wrow"); if (!r) return;
    const box = r.nextElementSibling; box.hidden = !box.hidden;
    if (box.hidden || box.textContent) return;
    box.textContent = "Loading…";
    try {
      const [e] = await api(`/api/cases/${encodeURIComponent(cid)}/events?around=${r.dataset.idx}&n=0`);
      box.textContent = JSON.stringify(e?.data ?? {}, null, 1);
    } catch (err) { box.textContent = err.message; }
  });
  $("#rawBtn")?.addEventListener("click", (e) => loadRaw(e.currentTarget.dataset.idx));
  $$(".ctx").forEach((b) => b.addEventListener("click", () => loadRaw(b.dataset.idx, true)));
}
/* the score and its reasons: what the log shows, then every point taken off and why. The points always add up to it */
function confSec(it) {
  const why = it.confidence_why, c = it.confidence;
  if (!why) return `<div class="sec"><h4>Confidence</h4><div class="bigconf"><strong style="color:${confColor(c)}">${confPct(c)}</strong></div>
    <p class="muted small cf-n">An earlier LENS gave this score, without its reasons. <button class="lnk" data-again="1">Analyse the case again</button></p></div>`;
  return `<div class="sec"><h4>Confidence</h4>
    <div class="bigconf"><strong style="color:${c ? confColor(c) : "var(--grey)"}">${c ? confPct(c) : "No verdict"}</strong>${c ? `<div class="bar"><b style="width:${c * 100}%;background:${confColor(c)}"></b></div>` : ""}</div>
    <ul class="led">${it.confidence_ok ? `<li><span class="ok">${ICON.check}</span><span>${esc(it.confidence_ok)}</span></li>` : ""}${why.map((w) => `<li><span class="${c ? "pts" : "pts no"}">${c ? `−${w.points}` : ICON.info}</span><span>${esc(w.text)}</span></li>`).join("")}</ul></div>`;
}
async function loadRaw(idx, scroll) {
  if (idx === "" || idx == null) return;
  const box = $("#rawBox"); box.innerHTML = '<div class="loading" style="padding:12px"><div class="spin"></div></div>';
  if (scroll) box.scrollIntoView({ behavior: "smooth", block: "start" });
  try {
    const evs = await api(`/api/cases/${encodeURIComponent(S.c.id)}/events?around=${idx}&n=20`);
    box.innerHTML = `<div class="card" style="box-shadow:none"><div class="tbl-wrap" style="max-height:420px"><table class="t raw"><thead><tr><th>Time</th><th>Log</th><th>Provider</th><th>ID</th></tr></thead><tbody>
      ${evs.map((e) => `<tr class="click ${String(e.idx) === String(idx) ? "hl" : ""}" data-i="${e.idx}" title="${esc((e.msg || "").slice(0, 600))}"><td>${fmt(e.time).slice(5)}</td><td>${esc(shortChan(e.channel))}</td>
        <td>${esc(e.provider.replace("Microsoft-Windows-", ""))}</td><td>${eidTag(e.eid, e.provider)}</td></tr>
        <tr class="dat" data-for="${e.idx}" style="display:none"><td colspan="4">${e.msg ? `<div class="lmsg">${esc(e.msg)}</div>` : ""}<pre class="data">${esc(JSON.stringify(e.data, null, 1))}</pre></td></tr>`).join("")}
      </tbody></table></div></div><div class="muted small" style="margin-top:6px">Click a row to see what the event says and its data. Highlighted row is the selected evidence.</div>`;
    $$("tr.click", box).forEach((r) => (r.onclick = () => { const d = $(`tr.dat[data-for="${r.dataset.i}"]`, box); d.style.display = d.style.display === "none" ? "" : "none"; }));
    $("tr.hl", box)?.scrollIntoView({ block: "center" });
  } catch (e) { box.innerHTML = `<div class="err" style="display:block">${esc(e.message)}</div>`; }
}
function openContext(idx, title) {
  openDrawer(`<div class="dr-h"><div style="flex:1"><h2>${esc(title)}</h2><div class="muted small">Events around this record</div></div>
    <button class="icon-btn dr-close" aria-label="Close">${ICON.x}</button></div><div class="dr-b"><div id="rawBox"></div></div>`);
  loadRaw(idx);
}

/* ------------------------------------------------------------------ export */
/* what an export holds: a format, the power cycles (all, a preset, what Power cycles shows, or picked one by one) and
   the parts. The format and parts are kept in this browser; the power cycles are chosen afresh each time */
const EXP_FMT = [["pdf", "PDF"], ["html", "HTML"], ["xlsx", "Excel"], ["csv", "CSV"], ["json", "JSON"]];
const EXP_NOTE = { pdf: "A report to read, print or attach to the claim.", html: "The same report as one file to open in a browser.",
  xlsx: "A workbook to filter and sort: a sheet for each part.", csv: "One row for each power cycle chosen.",
  json: "The full result for the power cycles chosen, for other tools." };
/* four parts, in plain words (lens/report.py UI_PARTS); the AI's part goes with each of the first three */
const EXP_PARTS = [["overview", "Case overview", "counts, hard-shutdown causes, triggers, the AI summary, log coverage"],
  ["cycles", "Power cycles table", "one row each: what happened, the drive, the trigger, LENS's and the AI's verdict"],
  ["details", "Each power cycle in full", "everything its panel shows: the AI review, the drive and app events before and after, the trigger, confidence, evidence"],
  ["logs", "Every drive and app event in the log", "the whole log, not only around these power cycles - long"]];
const EXP_DEF = { overview: true, cycles: true, details: true, logs: false };
/* the panel's Download: one power cycle, everything its panel shows */
const EXP_ONE = [["pdf", "PDF"], ["html", "HTML"], ["xlsx", "Excel"], ["json", "JSON"]];
function expSets() {
  const items = S.c.items, shown = filtered();
  const sets = [["all", "All power cycles", items]];
  if (shown.length !== items.length) sets.push(["shown", "As shown in Power cycles", shown]);
  sets.push(["hard", "Hard shutdowns", items.filter((x) => x.type === "hard")],
    ["drive", "Drive problems", items.filter(isSuspect)], ["samsung", `${HV()} drive`, items.filter(hlCycle)],
    ["software", "Triggered by software", items.filter(isSoftware)]);
  return sets.filter(([k, , l]) => k === "all" || l.length);
}
/* ids: open on just these power cycles (the detail panel's Export); inc: these parts (the AI panel's Download - your
   usual parts stay as they were); title: under the heading; ai: {label, summary} - the AI panel's summary of the power
   cycles chosen, put in the report */
function openExport({ ids, inc, title, ai } = {}) {
  const c = S.c; if (!c) return;
  const saved = store.get("exp2", {}), sets = expSets();
  const X = { fmt: EXP_FMT.some(([k]) => k === saved.fmt) ? saved.fmt : "pdf",
    inc: inc ? { ...Object.fromEntries(EXP_PARTS.map(([k]) => [k, false])), ...inc } : { ...EXP_DEF, ...(saved.inc || {}) },
    names: store.get("expNames", false), set: ids ? "pick" : S.tab === "cycles" && sets.some(([k]) => k === "shown") ? "shown" : "all" };
  X.ids = new Set(ids || sets.find(([k]) => k === X.set)[2].map((x) => x.id));
  const d = $("#dlg");
  d.innerHTML = `<div class="dlg-h"><h2>Export</h2><span class="muted small">${esc(title || c.case_name)}</span><button class="icon-btn" id="xpX" aria-label="Close">${ICON.x}</button></div>
    <div class="dlg-b">
      <div class="xp-row"><span class="xp-l">Format</span><div class="seg">${EXP_FMT.map(([k, l]) => `<button data-fmt="${k}">${l}</button>`).join("")}</div></div>
      <div class="xp-note muted small" id="xpNote"></div>
      <div class="xp-row"><span class="xp-l">Power cycles</span><select id="xpSet">${sets.map(([k, l, list]) => `<option value="${k}">${esc(l)} · ${list.length.toLocaleString()}</option>`).join("")}<option value="pick">Choose…</option></select></div>
      <div class="xp-pick" id="xpPick"><div class="xp-pick-h"><span id="xpPickN"></span><span class="spacer"></span><a data-all="1">All</a>·<a data-all="0">None</a></div>
        <div class="xp-list scrl">${c.items.map((it) => `<label class="xp-it"><input type="checkbox" value="${esc(it.id)}"><b class="mono">${esc(it.id)}</b>${chip(it.type)}<span class="xp-t">${fmt(startOf(it), false)}</span><span class="muted" title="${esc(it.subtype)}">${esc(it.subtype)}</span></label>`).join("")}</div></div>
      <div class="xp-row top" id="xpPartsRow"><span class="xp-l">Include</span><div class="xp-parts">${EXP_PARTS.map(([k, l, s]) => `<label><input type="checkbox" data-part="${k}"><span>${l}${s ? `<small>${s}</small>` : ""}</span></label>`).join("")}</div></div>
      <label class="xp-names" title="The accounts of the people who shut the PC down. Left out by default: an export leaves this PC, and a claim needs to know that a user did it, not who. Windows' own accounts are always shown."><input type="checkbox" id="xpNames"> Include people's account names</label>
      <div class="err" id="xpErr"></div>
    </div>
    <div class="dlg-f"><span class="muted small" id="xpSum"></span><span class="spacer"></span><button class="btn ghost" id="xpCancel">Cancel</button><button class="btn primary" id="xpGo"></button></div>`;
  const go = $("#xpGo"), boxes = $$(".xp-it input", d), err = $("#xpErr");
  $("#xpSet").value = X.set; $("#xpNames").checked = X.names;
  $$("[data-part]", d).forEach((b) => (b.checked = !!X.inc[b.dataset.part]));
  const update = () => {
    const parts = ["pdf", "html", "xlsx"].includes(X.fmt), n = X.ids.size, all = c.items.length;
    $$("[data-fmt]", d).forEach((b) => b.classList.toggle("on", b.dataset.fmt === X.fmt));
    $("#xpNote").textContent = EXP_NOTE[X.fmt];
    $("#xpPartsRow").hidden = !parts;   // CSV and JSON have no parts: a table, the result
    $("#xpPick").hidden = X.set !== "pick";
    $("#xpPickN").textContent = `${n.toLocaleString()} of ${all.toLocaleString()} chosen`;
    const long = parts && X.fmt !== "xlsx" && X.inc.details && n > 200 ? " · a long report: choose fewer, or leave out “Each power cycle in full”" : "";
    $("#xpSum").textContent = `${n === all ? "All" : `${n.toLocaleString()} of`} ${all.toLocaleString()} power cycles${long}`;
    go.disabled = (parts && !Object.values(X.inc).some(Boolean)) || (n === 0 && (!parts || X.inc.cycles || X.inc.details));
    go.textContent = `Export ${EXP_FMT.find(([k]) => k === X.fmt)[1]}`;
  };
  const tick = () => boxes.forEach((b) => (b.checked = X.ids.has(b.value)));
  $$("[data-fmt]", d).forEach((b) => (b.onclick = () => { X.fmt = b.dataset.fmt; update(); }));
  $("#xpSet").onchange = (e) => {   // a preset sets the ticks; Choose… keeps them, to change one by one
    X.set = e.target.value;
    if (X.set !== "pick") X.ids = new Set(sets.find(([k]) => k === X.set)[2].map((x) => x.id));
    tick(); update();
  };
  boxes.forEach((b) => (b.onchange = () => { X.ids[b.checked ? "add" : "delete"](b.value); update(); }));
  $$("[data-all]", d).forEach((a) => (a.onclick = () => { X.ids = new Set(a.dataset.all === "1" ? c.items.map((x) => x.id) : []); tick(); update(); }));
  $$("[data-part]", d).forEach((b) => (b.onchange = () => { X.inc[b.dataset.part] = b.checked; update(); }));
  $("#xpNames").onchange = (e) => (X.names = e.target.checked);
  $("#xpX").onclick = $("#xpCancel").onclick = closeExport;
  go.onclick = async () => {
    store.set("exp2", { fmt: X.fmt, inc: inc ? saved.inc || EXP_DEF : X.inc }); store.set("expNames", X.names);
    const all = X.ids.size === c.items.length;
    const body = { format: X.fmt, ids: all ? null : c.items.filter((x) => X.ids.has(x.id)).map((x) => x.id), include: X.inc, names: X.names, tz: tzOffset(),
      ...(ai ? { ai_label: ai.label, ai_summary: ai.summary } : {}) };
    err.style.display = "none"; go.disabled = true; go.textContent = X.fmt === "pdf" ? "Making the PDF…" : "Preparing…";
    try {
      const r = await exportFetch(c.id, body);
      if (r.print) {   // no Edge or Chrome to make the PDF: the browser prints the report (Save as PDF)
        await printHtml(await (await exportFetch(c.id, { ...body, format: "html" })).blob.text());
        closeExport(); return toast("Choose “Save as PDF” in the print window");
      }
      saveBlob(r.blob, r.name); closeExport(); toast(`Exported ${r.name}`);
    } catch (e) { err.textContent = e.message; err.style.display = "block"; }
    finally { if (go.isConnected) update(); }
  };
  tick(); update();
  d.classList.add("open"); $("#dlgBack").classList.add("open"); layer(d, true); go.focus();
  const first = ids && boxes.find((b) => b.checked)?.closest(".xp-it"), list = $(".xp-list", d);   // the one from the panel, in view
  if (first) list.scrollTop = first.offsetTop - list.offsetTop - list.clientHeight / 2;
}
/* a power cycle's panel, Download: everything the panel shows - its times, the AI review, the drive (analysis and every
   event before and after), the trigger and every app, update and service event before and after, confidence, flags,
   evidence. Only the format to choose (and whether people's account names go too) */
function exportOne(id) {
  const c = S.c, it = c?.items.find((x) => x.id === id); if (!it) return;
  const last = store.get("expOne", "pdf"), X = { fmt: EXP_ONE.some(([k]) => k === last) ? last : "pdf", names: store.get("expNames", false) };
  const d = $("#dlg");
  d.innerHTML = `<div class="dlg-h"><h2>Download ${esc(id)}</h2><span class="muted small">${esc(TYPES[it.type].label)} · ${startOf(it) || it.type === "sleep" ? fmt(startOf(it)) : EARLY}</span><button class="icon-btn" id="xpX" aria-label="Close">${ICON.x}</button></div>
    <div class="dlg-b">
      <div class="xp-row"><span class="xp-l">Format</span><div class="seg">${EXP_ONE.map(([k, l]) => `<button data-fmt="${k}">${l}</button>`).join("")}</div></div>
      <div class="xp-note muted small">Everything in ${esc(id)}'s panel: the AI review, the drive's analysis and every drive event before and after, the trigger and every app, update and service event before and after, the confidence, flags and evidence.</div>
      <label class="xp-names" title="The accounts of the people who shut the PC down. Left out by default: a download leaves this PC. Windows' own accounts are always shown."><input type="checkbox" id="xpNames"> Include people's account names</label>
      <div class="err" id="xpErr"></div>
    </div>
    <div class="dlg-f"><span class="spacer"></span><button class="btn ghost" id="xpCancel">Cancel</button><button class="btn primary" id="xpGo"></button></div>`;
  const go = $("#xpGo"), err = $("#xpErr");
  const update = () => { $$("[data-fmt]", d).forEach((b) => b.classList.toggle("on", b.dataset.fmt === X.fmt)); go.disabled = false; go.textContent = `Download ${EXP_ONE.find(([k]) => k === X.fmt)[1]}`; };
  $$("[data-fmt]", d).forEach((b) => (b.onclick = () => { X.fmt = b.dataset.fmt; update(); }));
  $("#xpNames").checked = X.names; $("#xpNames").onchange = (e) => (X.names = e.target.checked);
  $("#xpX").onclick = $("#xpCancel").onclick = closeExport;
  go.onclick = async () => {
    store.set("expOne", X.fmt); store.set("expNames", X.names);
    const body = { format: X.fmt, ids: [id], include: { details: true, cycles: X.fmt === "xlsx" }, names: X.names, tz: tzOffset() };
    err.style.display = "none"; go.disabled = true; go.textContent = X.fmt === "pdf" ? "Making the PDF…" : "Preparing…";
    try {
      const r = await exportFetch(c.id, body);
      if (r.print) {   // no Edge or Chrome to make the PDF: the browser prints the report (Save as PDF)
        await printHtml(await (await exportFetch(c.id, { ...body, format: "html" })).blob.text());
        closeExport(); return toast("Choose “Save as PDF” in the print window");
      }
      saveBlob(r.blob, r.name); closeExport(); toast(`Downloaded ${r.name}`);
    } catch (e) { err.textContent = e.message; err.style.display = "block"; }
    finally { if (go.isConnected) update(); }
  };
  update();
  d.classList.add("open"); $("#dlgBack").classList.add("open"); layer(d, true); go.focus();
}
function closeExport() { $("#dlg").classList.remove("open"); $("#dlgBack").classList.remove("open"); layer($("#dlg"), false); }
async function exportFetch(cid, body) {
  const r = await fetch(`/api/cases/${encodeURIComponent(cid)}/export`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  if (!r.ok) {
    const j = await r.json().catch(() => ({}));
    if (j.print) return { print: true };
    throw new Error(j.error || `Export failed (${r.status})`);
  }
  const name = /filename="([^"]+)"/.exec(r.headers.get("Content-Disposition") || "")?.[1] || `LENS.${body.format}`;
  return { blob: await r.blob(), name };
}
function saveBlob(blob, name) {
  const a = document.createElement("a"); a.href = URL.createObjectURL(blob); a.download = name;
  document.body.appendChild(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 60000);
}
/* the report in a hidden frame, printed: the browser's own Save as PDF */
async function printHtml(html) {
  const f = document.createElement("iframe");
  f.style.cssText = "position:fixed;right:0;bottom:0;width:0;height:0;border:0";
  document.body.appendChild(f);
  await new Promise((ok) => { f.onload = ok; f.srcdoc = html; });
  f.contentWindow.focus(); f.contentWindow.print();
  setTimeout(() => f.remove(), 60000);
}

/* ------------------------------------------------------------------ timeline */
/* two views of the tab: the timeline, and Compare (compare.js): a power cycle that failed beside one that passed */
const TL_VIEWS = [["line", "Timeline"], ["compare", "Compare pass / fail"]];
const tlSeg = () => `<div class="seg mini" role="tablist" aria-label="Timeline view">${TL_VIEWS.map(([k, l]) => { const on = (S.tl?.view || "line") === k; return `<button role="tab" aria-selected="${on}" class="${on ? "on" : ""}" data-tlv="${k}">${l}</button>`; }).join("")}</div>`;
const wireTlSeg = () => $$("[data-tlv]").forEach((b) => (b.onclick = () => { S.tl.view = b.dataset.tlv; tabTimeline(); $(`[data-tlv="${b.dataset.tlv}"]`)?.focus(); }));
function tabTimeline() {
  const c = S.c;
  S.tl = S.tl || {};
  if (S.tl.view === "compare") return tabCompare();
  if (S.tl.t0 == null) { const pad = (c.coverage.end_ts - c.coverage.start_ts) * 0.01 || 60; S.tl.t0 = c.coverage.start_ts - pad; S.tl.t1 = c.coverage.end_ts + pad; }
  if (S.tl.cur == null) { const it = c.items.find((x) => x.type === "hard" && offOn(x)[0]); S.tl.cur = it ? offOn(it)[0] : c.coverage.start_ts; }
  S.tl.win = S.tl.win || store.get("tlwin", 5);
  /* one card: the timeline, then the logs at its line, so both fit on one screen; the legend opens on hover */
  $("#tabBody").innerHTML = `
    <div class="card"><div class="card-h">${tlSeg()}
      <div class="tl-tools"><span class="muted small">Click a moment to read its logs below</span>
        <span class="menu tl-leg"><button class="btn">Help</button><div class="menu-pop legend">
          <b>Moving around</b><span>Scroll: zoom · Drag: pan</span><span>Click, or drag the line: the logs at that moment</span><span>Shift and drag: every log in a range</span><span>← → the next event · with Shift: the next power cycle</span><b>What the marks mean</b>
          <span><i style="background:var(--accent);opacity:.35"></i>Powered on (boot session)</span>
          ${Object.entries(TYPES).map(([k, v]) => `<span><i style="background:${v.color}"></i>${v.label}</span>`).join("")}
          <span><i style="background:var(--warn)"></i>Storage / app warning</span><span><i style="background:var(--bad)"></i>Storage error / reset, app crash</span>
          <span><i style="background:var(--ok);opacity:.6"></i>Drive normal activity</span>
          <span><i style="background:var(--sam-soft);box-shadow:inset 0 0 0 1.5px var(--sam)"></i>${esc(HV())} drive lane</span>
          <span><i style="background:var(--accent)"></i>Update / install / restart</span>
          <span><i style="background:var(--ink)"></i>The line, or a range's start and end: their logs are listed below</span></div></span>
        <button class="btn" id="zin" aria-label="Zoom in">+</button><button class="btn" id="zout" aria-label="Zoom out">−</button><button class="btn" id="zfit" title="Show the whole log">Fit</button></div></div>
      <div class="card-b"><div class="tl-wrap" id="tlwrap"><svg id="tlsvg" role="img" aria-label="Timeline of every power cycle, drive event and app event. The Power cycles tab lists the same as a table; the left and right arrow keys move the line, and the logs at it are listed below."></svg><div class="tl-band" id="tlband"></div>
        <div class="tl-cur" id="tlcur"><div class="grab"></div><span class="lbl" title="Drag to move through time"></span></div>
        <div class="tl-cur" id="tlA" data-end="a"><div class="grab"></div><span class="lbl" title="Start of the range: drag to move it"></span></div>
        <div class="tl-cur" id="tlB" data-end="b"><div class="grab"></div><span class="lbl" title="End of the range: drag to move it"></span></div></div>
      <div class="lc-slot" id="lcSlot"><div class="lc-back" id="lcBack"></div><div class="lc-box" id="lcBox">
      <div class="lc-bar"><h3 id="lcH">Logs at the line</h3><span class="muted small" id="lcT"></span><span class="spacer"></span>
        <button class="btn" id="lcPrev" aria-label="Earlier">‹</button><button class="btn" id="lcNext" aria-label="Later">›</button>
        <select id="lcW" title="How far either side of the line" aria-label="How far either side of the line">${[1, 5, 10, 30, 60].map((v) => `<option value="${v}" ${v === S.tl.win ? "selected" : ""}>± ${v} s</option>`).join("")}</select>
        <button class="btn" id="lcR" title="Every log between a start and an end line">Range</button><button class="btn ico" id="lcMax"></button></div>
      <div class="lc-grid" id="lcGrid">${LOGS.map(([k, n]) => `<div class="lc"><div class="lc-h"><b>${n}</b><span class="muted small" id="lcn-${k}"></span></div><div class="lc-b" id="lc-${k}"></div></div>`).join("")}</div></div></div></div></div>`;
  wireTlSeg();
  drawTimeline();
  const svg = $("#tlsvg");
  svg.addEventListener("wheel", (e) => {
    e.preventDefault(); const r = svg.getBoundingClientRect();
    const d = Math.abs(e.deltaX) > Math.abs(e.deltaY) ? e.deltaX : e.shiftKey ? e.deltaY : 0;   // sideways = pan
    if (!d) return zoomAt((e.clientX - r.left) / r.width, e.deltaY > 0 ? 1.25 : 0.8);
    const dt = (d / (r.width - TL_LW - TL_R)) * (S.tl.t1 - S.tl.t0); S.tl.t0 += dt; S.tl.t1 += dt; queueDraw();
  }, { passive: false });
  /* one set of listeners for every mark: tooltips, clicks, and a drag to pan (a press that does not move puts the line there) */
  const tt = $("#tooltip");
  let drag = null;
  svg.addEventListener("mousedown", (e) => {   // with Shift a drag draws a range instead
    if (e.target.closest(".mk, .ctxe")) return;
    drag = { x: e.clientX, t0: S.tl.t0, t1: S.tl.t1, moved: false, from: e.shiftKey ? tlT(e.clientX) : null };
    if (!e.shiftKey) svg.classList.add("drag");
  });
  window.onmouseup = (e) => {
    if (drag && !drag.moved && $("#tlsvg")) clickAt(tlT(e.clientX));
    drag = null; $("#tlsvg")?.classList.remove("drag");
  };
  svg.addEventListener("mousemove", (e) => {
    if (drag && (drag.moved || Math.abs(e.clientX - drag.x) >= 4)) {
      drag.moved = true; tt.style.opacity = 0;
      if (drag.from != null) { const t = tlT(e.clientX); return setRange({ a: Math.min(drag.from, t), b: Math.max(drag.from, t) + 1e-3 }); }
      const r = svg.getBoundingClientRect(), dt = ((drag.x - e.clientX) / (r.width - TL_LW)) * (drag.t1 - drag.t0);
      S.tl.t0 = drag.t0 + dt; S.tl.t1 = drag.t1 + dt; queueDraw();
      return;
    }
    const n = e.target.closest(".hit");
    if (!n) { tt.style.opacity = 0; return; }
    tt.innerHTML = n.dataset.tip; tt.style.opacity = 1;
    tt.style.left = Math.min(innerWidth - 310, e.clientX + 14) + "px"; tt.style.top = e.clientY + 14 + "px";
  });
  svg.addEventListener("mouseleave", () => (tt.style.opacity = 0));
  svg.addEventListener("click", (e) => {
    const n = e.target.closest(".mk, .ctxe"); if (!n) return;
    tt.style.opacity = 0;
    if (n.classList.contains("ctxe")) return moveTo(+n.dataset.t);
    const it = c.items.find((x) => x.id === n.dataset.id); if (it?.time_ts) moveTo(it.time_ts);
    openDetail(n.dataset.id);
  });
  $$(".tl-cur", $("#tlwrap")).forEach((cur) => cur.addEventListener("pointerdown", (e) => {   // the line, or a range's start or end
    e.preventDefault(); cur.classList.add("on"); $("#tooltip").style.opacity = 0;   // the drag listens on the window, so a fast move does not lose it
    const move = (ev) => (cur.dataset.end ? moveEnd(cur.dataset.end, tlT(ev.clientX)) : setCursor(tlT(ev.clientX), { snap: true }));
    const up = () => { removeEventListener("pointermove", move); removeEventListener("pointerup", up); removeEventListener("pointercancel", up); cur.classList.remove("on"); };
    addEventListener("pointermove", move); addEventListener("pointerup", up); addEventListener("pointercancel", up);
  }));
  $("#zin").onclick = () => zoomAt(0.5, 0.6); $("#zout").onclick = () => zoomAt(0.5, 1.6);
  $("#zfit").onclick = () => { S.tl.t0 = null; tabTimeline(); };
  $("#lcPrev").onclick = (e) => stepCursor(-1, e.shiftKey); $("#lcNext").onclick = (e) => stepCursor(1, e.shiftKey);
  $("#lcW").onchange = (e) => { S.tl.win = +e.target.value; store.set("tlwin", S.tl.win); placeCursor(); renderLogs(); };
  $("#lcR").onclick = () => setRange(S.tl.range ? null : startRange());
  /* the bigger view: the button, a click outside or Esc puts it back; the wheel scrolls the lists, never the page behind */
  const box = $("#lcBox");
  $("#lcMax").onclick = () => logsMax(!box.classList.contains("max"));
  $("#lcBack").onclick = () => logsMax(false);
  [box, $("#lcBack")].forEach((el) => el.addEventListener("wheel", (e) => {
    if (box.classList.contains("max") && !e.target.closest(".lc-b")) e.preventDefault();
  }, { passive: false }));
  /* a range lists from its start: the next rows come as a list is scrolled to its end */
  $$(".lc-b").forEach((box) => box.addEventListener("scroll", () => {
    if (!S.tl.range || box._more || !box.querySelector(".lshow") || box.scrollTop + box.clientHeight < box.scrollHeight - 80) return;
    box._more = true; box._n += LOG_MAX; queueLogs();
  }));
  $("#lcGrid").onclick = (ev) => {
    const j = ev.target.closest(".ljump"); if (j) return moveTo(+j.dataset.t);
    const s = ev.target.closest(".lshow"); if (s) { s.closest(".lc-b")._n += LOG_MAX; return renderLogs(); }
    const r = ev.target.closest(".lr"), ix = S.ix; if (!r || !ix) return;
    const i = +r.dataset.idx;
    if (ix.open.has(i)) ix.open.delete(i); else { ix.open.add(i); if (!ix.full.has(i)) loadFull(ix, i); }
    renderLogs();
  };
  window.onresize = () => { if (S.tab === "timeline") { drawTimeline(); sizeLogs(); } };
  rangeBar(); logsMax(false); renderLogs();
  loadIndex().then(renderLogs).catch((e) => LOGS.forEach(([k]) => { const b = $(`#lc-${k}`); if (b) b.innerHTML = `<div class="lempty">${esc(e.message)}</div>`; }));
}
function zoomAt(frac, k) {
  const W = $("#tlsvg").getBoundingClientRect().width;
  const f = Math.min(1, Math.max(0, (frac * W - TL_LW) / (W - TL_LW - TL_R)));
  const span = S.tl.t1 - S.tl.t0, ns = Math.max(120, span * k), at = S.tl.t0 + f * span;
  S.tl.t0 = at - f * ns; S.tl.t1 = at + (1 - f) * ns; queueDraw();
}
function drawTimeline() {
  const svg = $("#tlsvg"), c = S.c; if (!svg) return;
  const W = svg.getBoundingClientRect().width || 900, LW = TL_LW, R = TL_R;
  S.tl.W = W;
  const chans = c.channels;
  const hasHl = c.storage_events.some((e) => isHl(e.hl));
  const lanes = [["power", "Power state", 34], ["trans", "Transitions", 34], ["sleep", "Sleep", 26],
    ...(hasHl ? [["hl", `${HV()} drive`, 26]] : []), ["drive", hasHl ? "Other storage" : "Drive events", 26],
    ...(c.software_events ? [["sw", "Apps & updates", 26]] : []), ...chans.map((ch, i) => ["ch" + i, shortChan(ch.channel), 18])];
  let y = 34; const ly = lanes.map(([k, n, h]) => { const o = { k, n, y, h }; y += h + 8; return o; });
  const L = Object.fromEntries(ly.map((l) => [l.k, l]));
  const H = y + 6; svg.setAttribute("viewBox", `0 0 ${W} ${H}`); svg.style.height = H + "px";
  const { t0, t1 } = S.tl, x = (t) => LW + ((t - t0) / (t1 - t0)) * (W - LW - R);
  const vis = (a, b) => b >= t0 && a <= t1;
  const out = [];
  // grid + axis
  const span = t1 - t0, steps = [60, 300, 900, 1800, 3600, 10800, 21600, 43200, 86400, 172800, 604800];
  const step = steps.find((s) => span / s <= 9) || 604800;
  const off = tzOffset() * 60;
  for (let t = Math.ceil((t0 + off) / step) * step - off; t <= t1; t += step) {
    const xx = x(t); if (xx < LW) continue;
    out.push(`<line x1="${xx}" x2="${xx}" y1="22" y2="${H - 4}" stroke="var(--line-2)"/>`);
    const lbl = step >= 86400 ? fmtTs(t, false).slice(5, 10) : step >= 3600 ? fmtTs(t, false).slice(5, 16) : fmtTs(t, false).slice(11, 16);
    out.push(`<text x="${xx + 3}" y="15" font-size="10.5" fill="var(--muted)">${lbl}</text>`);
  }
  ly.forEach((l) => out.push(`<text x="10" y="${l.y + l.h / 2 + 4}" font-size="11.5" fill="${l.k === "hl" ? "var(--sam)" : "var(--ink-2)"}" font-weight="${l.h > 20 ? 600 : 400}">${esc(l.n.length > 22 ? l.n.slice(0, 21) + "…" : l.n)}</text>`,
    l.k === "hl" ? `<rect x="${LW}" y="${l.y}" width="${W - LW - R}" height="${l.h}" rx="5" fill="var(--sam-soft)" stroke="var(--sam)" stroke-width="1"/>`
      : `<rect x="${LW}" y="${l.y}" width="${W - LW - R}" height="${l.h}" rx="5" fill="var(--panel-2)"/>`));
  const clipX = (a, b) => [Math.max(LW, x(a)), Math.min(W - R, x(b))];
  /* a lane with hundreds of marks in view (a case with thousands of power cycles, zoomed out) keeps its most important
     one per slot of a mark's width, and the tooltip says how many more are there: it stays a few thousand nodes and
     pans smoothly. Lanes with fewer marks draw every one, as before */
  const LOD = 300;
  const more = (n) => (n > 1 ? `<br><i>+${(n - 1).toLocaleString()} more here · zoom in</i>` : "");
  const bin = (list, px, rank, w = 3) => {   // w: pixels per slot, about a mark's width - closer marks overlap anyway
    if (list.length <= LOD) return list.map((m) => ({ m, n: 1 }));
    const best = new Map();
    for (const m of list) {
      const k = Math.round(px(m) / w), b = best.get(k);
      if (!b) best.set(k, { m, n: 1 });
      else { b.n++; if (rank(m) > rank(b.m)) b.m = m; }
    }
    return [...best.values()];
  };
  const T = (e) => e._t ?? (e._t = tsOf(e.time));
  // sessions: with hundreds in view, ones that touch at this zoom become one bar
  const L0 = L.power, inView = c.sessions.filter((s) => vis(s.start_ts, s.end_ts)), merge = inView.length > LOD;
  let run = null;
  const flush = () => {
    if (!run) return; const s = run.first;
    const tip = run.n === 1 ? `<b>Boot session ${s.id}</b>${fmtTs(s.start_ts)} → ${fmtTs(s.end_ts)}<br>${s.boot_type || (s.partial_start ? "started before log" : "")}`
      : `<b>${run.n.toLocaleString()} boot sessions</b>${fmtTs(s.start_ts)} → ${fmtTs(run.end)}<br><i>zoom in to see each</i>`;
    out.push(`<rect class="hit" data-tip="${esc(tip)}" x="${run.a}" y="${L0.y + 6}" width="${Math.max(2, run.b - run.a)}" height="${L0.h - 12}" rx="4" fill="var(--accent)" opacity=".28"/>`);
  };
  inView.forEach((s) => {
    const [a, b] = clipX(s.start_ts, s.end_ts);
    if (merge && run && a <= run.b + 1) { run.b = Math.max(run.b, b); run.n++; run.end = s.end_ts; }
    else { flush(); run = { a, b, n: 1, first: s, end: s.end_ts }; }
  });
  flush();
  // transitions and sleeps: a hard shutdown wins its pixel
  const L1 = L.trans, L2 = L.sleep, TR = { hard: 4, unknown: 3, restart: 2, shutdown: 1 };
  const tipOf = (it) => `<b>${it.id} · ${TYPES[it.type].label}</b>${esc(it.subtype)}<br>${fmtTs(it.time_ts)}${it.confidence ? ` · confidence ${confPct(it.confidence)}` : ""}${isSuspect(it) ? `<br>Drive before it: ${esc(it.drive.cause_label)}` : ""}${hlCycle(it) ? ` · ${esc(it.drive.highlight_label)}` : ""}${it.software && it.type !== "sleep" && SW_CLS[it.software.strength] ? `<br>Trigger: ${esc(it.software.label)} (${esc(it.software.strength_label)})` : ""}`;
  const span2 = (it) => { const [a, b] = offOn(it); return it.type === "sleep" ? [a || b, b || a] : [a || b, b]; };
  const sleeps = [], trans = [];
  c.items.forEach((it) => { const [a, b] = span2(it); if (vis(a, b)) (it.type === "sleep" ? sleeps : trans).push(it); });
  bin(sleeps, (it) => clipX(...span2(it))[0], (it) => (it.open ? 1 : 0)).forEach(({ m: it, n }) => {
    const [xa, xb] = clipX(...span2(it)), col = TYPES.sleep.color;
    out.push(`<rect class="hit mk" data-id="${it.id}" data-tip="${esc(tipOf(it) + more(n))}" x="${xa}" y="${L2.y + 5}" width="${Math.max(5, xb - xa)}" height="${L2.h - 10}" rx="3" fill="${col}" opacity=".85"/>`);
    if (it.open) out.push(`<text x="${xb + 4}" y="${L2.y + L2.h / 2 + 4}" font-size="11" fill="${col}">no resume</text>`);
  });
  bin(trans, (it) => x(span2(it)[0]), (it) => TR[it.type] || 0, 6).forEach(({ m: it, n }) => {
    const [a, b] = span2(it), [xa, xb] = clipX(a, b), cy = L1.y + L1.h / 2, col = TYPES[it.type].color;
    if (xb - xa >= 1) out.push(`<line x1="${xa}" x2="${xb}" y1="${cy}" y2="${cy}" stroke="${col}" stroke-width="2" stroke-dasharray="3 3" opacity=".7"/>`);
    out.push(`<g class="hit mk" data-id="${it.id}" data-tip="${esc(tipOf(it) + more(n))}" transform="translate(${x(a)},${cy})"><circle r="7" fill="${col}" stroke="var(--panel)" stroke-width="2"/></g>`);
  });
  // drive events: the highlighted vendor's drive on its own lane; the worst state wins its pixel, and normal activity
  // (Information events) is a thin green tick drawn under the problems
  const SEV = { missing: 5, reset: 4, error: 3, slow: 2, warning: 1 }, sev = (e) => (SEV[e.state] || 0) * 2 + (e.hl === "yes" ? 1 : 0);
  bin(c.storage_events.filter((e) => vis(T(e), T(e))), (e) => x(T(e)) + (isHl(e.hl) ? 3e6 : 0), sev).sort((p, q) => sev(p.m) - sev(q.m)).forEach(({ m: e, n }) => {
    const t = T(e), ok = e.state === "info", col = ok ? "var(--ok)" : STATE_COLOR[e.state] || "var(--warn)", l = isHl(e.hl) ? L.hl : L.drive;
    const who = e.dev_basis !== undefined ? `<br>${esc(e.dev || "drive not identified")}${e.hl === "probably" ? " (the only one)" : ""}` : "";
    const tip = `<b>${e.eid} · ${esc(e.label)}</b>${esc(e.provider)}${ok ? " · normal activity" : ""}<br>${fmt(e.time)}${who}${more(n)}`;
    out.push(ok ? `<rect class="hit ctxe" data-t="${t}" data-tip="${esc(tip)}" x="${x(t) - 1}" y="${l.y + 7}" width="2" height="${l.h - 14}" fill="${col}" opacity=".6"/>`
      : `<rect class="hit ctxe" data-t="${t}" data-tip="${esc(tip)}" x="${x(t) - 2}" y="${l.y + 4}" width="4" height="${l.h - 8}" rx="1.5" fill="${col}" ${e.hl === "probably" ? 'opacity=".6"' : ""}/>`);
  });
  // apps & updates: problems and restart-related events; a crash wins its pixel over a restart over a warning
  const restartish = (e) => ["restart", "reboot"].includes(e.kind);
  if (L.sw) bin(c.software_events.filter((e) => (e.state !== "info" || restartish(e)) && vis(T(e), T(e))), (e) => x(T(e)),
    (e) => (e.state === "error" ? 3 : restartish(e) ? 2 : 1)).forEach(({ m: e, n }) => {
    const t = T(e), col = e.state === "error" ? "var(--bad)" : restartish(e) ? "var(--accent)" : "var(--warn)";
    out.push(`<rect class="hit ctxe" data-t="${t}" data-tip="${esc(`<b>${e.eid} · ${esc(e.label)}</b>${esc(e.subject || e.provider)}<br>${fmt(e.time)}${more(n)}`)}" x="${x(t) - 2}" y="${L.sw.y + 4}" width="4" height="${L.sw.h - 8}" rx="1.5" fill="${col}"/>`);
  });
  // coverage
  chans.forEach((ch, i) => {
    const l = L["ch" + i]; if (!vis(ch.start_ts, ch.end_ts)) return; const [a, b] = clipX(ch.start_ts, ch.end_ts);
    const col = ch.kind === "storport" ? "var(--purple)" : ch.kind === "application" ? "var(--ok)" : ch.kind === "system" ? "var(--accent)" : "var(--grey)";
    out.push(`<rect x="${a}" y="${l.y + 5}" width="${Math.max(2, b - a)}" height="${l.h - 10}" rx="3" fill="${col}" opacity=".55"/>`);
  });
  c.integrity.record_gaps.forEach((g) => {
    if (!vis(g.start_ts, g.end_ts)) return; const [a, b] = clipX(g.start_ts, g.end_ts);
    out.push(`<rect class="hit" data-tip="${esc(`<b>${g.missing} records missing</b>${esc(g.channel)}<br>${fmt(g.start)} → ${fmt(g.end)}`)}" x="${a}" y="26" width="${Math.max(3, b - a)}" height="${H - 30}" fill="var(--warn)" opacity=".14"/>`);
  });
  svg.innerHTML = out.join("");   // tooltips and clicks: the listeners set once in tabTimeline
  placeCursor();
}
/* pans and zooms redraw at most once a frame */
let drawQueued = false;
function queueDraw() { if (!drawQueued) { drawQueued = true; requestAnimationFrame(() => { drawQueued = false; drawTimeline(); }); } }

/* ------------------------------------------------------------------ timeline line: the logs at one moment */
/* the browser holds every event's time and log (one small index per case), so moving the line updates the counts,
   offsets and order in the same frame; what each event says comes from the server 256 at a time and is kept */
const TL_LW = 150, TL_R = 16;
const LOGS = [["s", "System"], ["a", "Application"], ["p", "Storport"]];
const PANEL_OF = { s: "s", a: "a", p: "p", o: "p" };   // other logs (e.g. Partition) sit with Storport
const LOG_MAX = 200, CHUNK = 256;
const LEVEL_STATE = { 1: "error", 2: "error", 3: "warning" };
const tlX = (t) => TL_LW + ((t - S.tl.t0) / (S.tl.t1 - S.tl.t0)) * (S.tl.W - TL_LW - TL_R);
function tlT(clientX) {
  const r = $("#tlsvg").getBoundingClientRect(), x = Math.min(r.width - TL_R, Math.max(TL_LW, clientX - r.left));
  return S.tl.t0 + ((x - TL_LW) / (r.width - TL_LW - TL_R)) * (S.tl.t1 - S.tl.t0);
}
function fmtMs(ts, date = false) {
  const d = new Date(Math.round((ts + tzOffset() * 60) * 1000)), p = (n, l = 2) => String(n).padStart(l, "0");
  return `${date ? `${d.getUTCFullYear()}-${p(d.getUTCMonth() + 1)}-${p(d.getUTCDate())} ` : ""}${p(d.getUTCHours())}:${p(d.getUTCMinutes())}:${p(d.getUTCSeconds())}.${p(d.getUTCMilliseconds(), 3)}`;
}
const fmtSec = (s) => (Math.abs(s) < 5e-4 ? "0.000 s" : `${s < 0 ? "−" : "+"}${Math.abs(s).toFixed(3)} s`);
function loadIndex() {
  const cid = S.c.id;
  if (S.ix?.cid === cid) return Promise.resolve(S.ix);
  if (S.ixLoad?.cid === cid) return S.ixLoad.p;
  const p = api(`/api/cases/${encodeURIComponent(cid)}/index`).then((r) => {
    const n = r.d.length, ts = new Float64Array(n), by = {};
    LOGS.forEach(([k]) => (by[k] = { n: 0 }));
    for (let i = 0, ms = r.t0; i < n; i++) { ms += r.d[i]; ts[i] = ms / 1000; by[PANEL_OF[r.k[i]]].n++; }
    Object.values(by).forEach((b) => { b.ts = new Float64Array(b.n); b.idx = new Int32Array(b.n); b.n = 0; });
    for (let i = 0; i < n; i++) { const b = by[PANEL_OF[r.k[i]]]; b.ts[b.n] = ts[i]; b.idx[b.n++] = i; }
    const ix = { cid, ts, by, rows: new Map(), full: new Map(), open: new Set() };
    if (S.c?.id === cid) S.ix = ix;
    return ix;
  });
  S.ixLoad = { cid, p };
  p.catch(() => { if (S.ixLoad?.p === p) S.ixLoad = null; });
  return p;
}
/* the line, or a range's start and end lines with the stretch between them shaded */
function placeCursor() {
  const tl = S.tl, band = $("#tlband"); if (!band || tl?.cur == null || !tl.W) return;
  const r = tl.range, x0 = TL_LW, x1 = tl.W - TL_R, clip = (x) => Math.min(x1, Math.max(x0, x));
  const [a, b] = r ? [r.a, r.b] : [tl.cur - tl.win, tl.cur + tl.win], xa = clip(tlX(a)), xb = clip(tlX(b)), cx = tlX(tl.cur);
  band.style.display = (r ? xb > xa : cx >= x0 - 1 && cx <= x1 + 1) ? "" : "none";
  band.classList.toggle("rng", !!r);
  band.style.left = `${xa}px`; band.style.width = `${Math.max(0, xb - xa)}px`;
  pin($("#tlcur"), r ? null : tl.cur, "mid"); pin($("#tlA"), r?.a, "left"); pin($("#tlB"), r?.b, "right");
}
/* one line and its time label: a range's labels open outwards (start to the left, end to the right), flipped at the edges */
function pin(el, t, side) {
  const tl = S.tl, x = t == null ? NaN : tlX(t), show = x >= TL_LW - 1 && x <= tl.W - TL_R + 1;
  el.style.display = show ? "" : "none";
  if (!show) return;
  el.style.left = `${x}px`;
  const lbl = $(".lbl", el), room = 130; lbl.textContent = fmtMs(t, true).slice(5);
  lbl.style.transform = side === "left" ? (x - room < TL_LW ? "translateX(0)" : "translateX(-100%)")
    : side === "right" ? (x + room > tl.W ? "translateX(-100%)" : "translateX(0)") : x > tl.W - 80 ? "translateX(-100%)" : "";
}
/* zoomed out, a pixel is minutes: a click or drag near events lands on the nearest one instead of on empty time */
function snapT(t) {
  const ix = S.ix, tl = S.tl; if (ix?.cid !== S.c.id || !ix.ts.length) return t;
  const a = ix.ts, i = bisect(a, (v) => v < t - tl.win);
  if (i < a.length && a[i] <= t + tl.win) return t;
  const j = bisect(a, (v) => v < t), near = [a[j - 1], a[j]].filter((v) => v !== undefined).sort((p, q) => Math.abs(p - t) - Math.abs(q - t))[0];
  return near !== undefined && Math.abs(near - t) <= (8 * (tl.t1 - tl.t0)) / Math.max(1, tl.W - TL_LW - TL_R) ? near : t;
}
function setCursor(t, { snap = false, follow = false } = {}) {
  const tl = S.tl; if (!tl || !Number.isFinite(t)) return;
  tl.cur = snap ? snapT(t) : t;
  if (follow && (tl.cur < tl.t0 || tl.cur > tl.t1)) { const h = (tl.t1 - tl.t0) / 2; tl.t0 = tl.cur - h; tl.t1 = tl.cur + h; drawTimeline(); }
  else placeCursor();
  queueLogs();
}
/* a range: every log between its start a and end b; null goes back to the line (inside the range) */
function setRange(r, { follow = false } = {}) {
  const tl = S.tl, old = tl.range;
  if (!r && old && (tl.cur < old.a || tl.cur > old.b)) tl.cur = (old.a + old.b) / 2;
  tl.range = r;
  rangeBar();
  if (follow && r && (r.a < tl.t0 || r.b > tl.t1)) {
    const span = Math.max(tl.t1 - tl.t0, (r.b - r.a) * 1.25), m = (r.a + r.b) / 2;
    tl.t0 = m - span / 2; tl.t1 = m + span / 2; drawTimeline();
  } else placeCursor();
  queueLogs();
}
/* a new range around the line (when it is in view): ± the chosen seconds, or a fifth of the view if that is wider */
function startRange() {
  const tl = S.tl, m = tl.cur >= tl.t0 && tl.cur <= tl.t1 ? tl.cur : (tl.t0 + tl.t1) / 2, h = Math.max(tl.win, (tl.t1 - tl.t0) / 10);
  return { a: m - h, b: m + h };
}
const moveEnd = (end, t) => { const r = S.tl.range; setRange(end === "a" ? { a: Math.min(t, r.b - 1e-3), b: r.b } : { a: r.a, b: Math.max(t, r.a + 1e-3) }); };
/* a click on the timeline: the line goes there, or the nearer end of a range */
function clickAt(t) {
  const r = S.tl.range;
  if (!r) return setCursor(t, { snap: true });
  moveEnd(Math.abs(t - r.a) <= Math.abs(t - r.b) ? "a" : "b", t);
}
/* a mark or a "next" link: the line moves there; a range keeps its length and centres on it when it is outside */
function moveTo(t) {
  const r = S.tl.range;
  if (!r) return setCursor(t, { follow: true });
  if (t < r.a || t > r.b) setRange({ a: t - (r.b - r.a) / 2, b: t + (r.b - r.a) / 2 }, { follow: true });
}
function rangeBar() {
  const r = S.tl.range, w = r ? "The same length" : "", b = $("#lcR"); if (!b) return;
  $("#lcH").textContent = r ? "Logs in the range" : "Logs at the line";
  b.classList.toggle("on", !!r); b.title = r ? "Back to one line" : "Every log between a start and an end line";
  $("#lcW").style.display = r ? "none" : "";
  $("#lcPrev").title = `${r ? `${w} earlier` : "Previous event"} (←) · Shift: previous power cycle`;
  $("#lcNext").title = `${r ? `${w} later` : "Next event"} (→) · Shift: next power cycle`;
}
/* ← → the next event in any of the logs (a range: the same length earlier / later); with Shift the next power cycle */
function stepCursor(dir, cycle) {
  const tl = S.tl, r = tl?.range; if (tl?.cur == null) return;
  if (r && !cycle) return setRange({ a: r.a + dir * (r.b - r.a), b: r.b + dir * (r.b - r.a) }, { follow: true });
  const t = r ? (r.a + r.b) / 2 : tl.cur;
  let a = S.ix?.cid === S.c.id ? S.ix.ts : [];
  if (cycle) a = S.c.items.map((x) => x.time_ts).filter((x) => x != null).sort((p, q) => p - q);
  const i = dir > 0 ? bisect(a, (v) => v <= t + 5e-4) : bisect(a, (v) => v < t - 5e-4) - 1;
  if (i < 0 || i >= a.length) return;
  if (r) setRange({ a: a[i] - (r.b - r.a) / 2, b: a[i] + (r.b - r.a) / 2 }, { follow: true });
  else setCursor(a[i], { follow: true });
}
/* the three logs fill what the window has left below the timeline, so both fit on one screen where they can */
function sizeLogs() {
  const g = $("#lcGrid"), card = $("#tlwrap")?.closest(".card"); if (!g || !card) return;
  const below = g.getBoundingClientRect().top - card.getBoundingClientRect().top;
  g.style.setProperty("--lch", `${Math.max(200, Math.min(520, innerHeight - 58 - below - 64))}px`);
}
/* the bigger view: the three logs side by side in a panel over most of the window (not all of it), to compare them at
   full height; ‹ › and ← → still move the line. The card keeps its place behind, and each list keeps the line's time
   in its middle */
function logsMax(on) {
  const box = $("#lcBox"), slot = $("#lcSlot"), b = $("#lcMax"); if (!box) return;
  if (on && !box.classList.contains("max")) slot.style.minHeight = `${slot.offsetHeight}px`;
  box.classList.toggle("max", on); $("#lcBack").classList.toggle("on", on);
  if (!on) { slot.style.minHeight = ""; sizeLogs(); }
  b.innerHTML = on ? ICON.shrink : ICON.grow;
  b.title = on ? "Back to the timeline (Esc)" : "Bigger view: the three logs side by side";
  b.setAttribute("aria-label", b.title);
  $("#tooltip").style.opacity = 0;
  $$(".lc-b").forEach((x) => { const n = $(".lnow", x); if (n) x.scrollTop = n.offsetTop - x.clientHeight / 2; });
}
function rangeText(r) {
  const a = fmtMs(r.a, true), b = fmtMs(r.b, true), d = r.b - r.a;
  return `${a} → ${a.slice(0, 10) === b.slice(0, 10) ? b.slice(11) : b} ${tzLabel()} · ${d < 10 ? `${d.toFixed(2)}s` : fmtDur(d)}`;
}
let logsQueued = false;
function queueLogs() { if (!logsQueued) { logsQueued = true; requestAnimationFrame(() => { logsQueued = false; renderLogs(); }); } }
/* the line: the events within ± w of it, the nearest 200 shown around a marker at the line's time.
   a range: every event from its start to its end, 200 more each time a list is scrolled to its end */
function renderLogs() {
  const tl = S.tl, ix = S.ix; if (!$("#lcGrid") || tl?.cur == null) return;
  const r = tl.range, t = tl.cur, w = tl.win, [p, q] = r ? [r.a, r.b] : [t - w, t + w], key = r ? `r${r.a}` : `${t}|${w}`;
  $("#lcT").textContent = r ? rangeText(r) : `${fmtMs(t, true)} ${tzLabel()}`;
  if (ix?.cid !== S.c.id) { LOGS.forEach(([k]) => { $(`#lc-${k}`).innerHTML = '<div class="lempty">Loading the logs…</div>'; }); return; }
  const miss = [], where = r ? "in the range" : `within ±${w} s`;
  LOGS.forEach(([k, name]) => {
    const b = ix.by[k], box = $(`#lc-${k}`), cnt = $(`#lcn-${k}`);
    box._more = false;
    if (!b.ts.length) { cnt.textContent = ""; box.innerHTML = `<div class="lempty">No ${name} log in this case</div>`; return; }
    const lo = bisect(b.ts, (v) => v < p), hi = bisect(b.ts, (v) => v <= q);
    const keep = box._key === key, top = box.scrollTop; box._key = key;   // a range keeps its scroll while only its end moves
    if (!keep) box._n = LOG_MAX;
    cnt.textContent = hi > lo ? `${(hi - lo).toLocaleString()} ${where}` : "";
    if (hi === lo) {
      box.innerHTML = `<div class="lempty">Nothing logged ${where}${lo > 0 ? `<a class="ljump" data-t="${b.ts[lo - 1]}">‹ previous: ${fmtDur((r ? p : t) - b.ts[lo - 1])} ${r ? "before the start" : "earlier"}</a>` : ""}${hi < b.ts.length ? `<a class="ljump" data-t="${b.ts[hi]}">next: ${fmtDur(b.ts[hi] - (r ? q : t))} ${r ? "after the end" : "later"} ›</a>` : ""}</div>`;
      return;
    }
    const at = r ? -1 : bisect(b.ts, (v) => v < t), a = r ? lo : Math.max(lo, Math.min(at - LOG_MAX / 2, hi - LOG_MAX)), z = Math.min(hi, a + (r ? box._n : LOG_MAX));
    const now = `<div class="lnow"><span>${fmtMs(t)}</span></div>`, html = [];
    const days = r && fmtMs(p, true).slice(0, 10) !== fmtMs(q, true).slice(0, 10);   // a range over midnight: a heading for each day
    let day = "";
    if (a > lo) html.push(`<div class="lmore">${(a - lo).toLocaleString()} earlier not shown</div>`);
    for (let i = a; i < z; i++) {
      if (i === at) html.push(now);
      if (days && fmtMs(b.ts[i], true).slice(0, 10) !== day) { day = fmtMs(b.ts[i], true).slice(0, 10); html.push(`<div class="lday">${day}</div>`); }
      const gi = b.idx[i], row = ix.rows.get(gi);
      if (!row) miss.push(gi);
      html.push(logRow(ix, gi, b.ts[i], b.ts[i] - (r ? p : t), row, !!r));
    }
    if (!r && at >= z) html.push(now);
    if (z < hi) html.push(r ? `<div class="lmore"><a class="lshow">Show ${Math.min(LOG_MAX, hi - z)} more</a> · ${(hi - z).toLocaleString()} later</div>`
      : `<div class="lmore">${(hi - z).toLocaleString()} later not shown</div>`);
    box.innerHTML = html.join("");
    box.scrollTop = keep ? top : r ? 0 : box.querySelector(".lnow").offsetTop - box.clientHeight / 2;
  });
  if (!miss.length) return;
  if (r) fetchIds(ix, miss);   // a range's rows can be far apart: only the ones listed
  else fetchRows(ix, Math.min(...miss), Math.max(...miss));
}
/* one event: its offset (from the line, or from a range's start) and time, what it is, and what it says - its message,
   when Windows wrote one, else its key fields. Clicked open: the whole message and every field */
function logRow(ix, i, ts, off, r, rng = false) {
  const st = r ? r.state || LEVEL_STATE[r.level] || "" : "", prov = r ? r.provider.replace("Microsoft-Windows-", "") : "";
  const log = r && !/^(System|Application|Microsoft-Windows-Storage-Storport\/Operational)$/i.test(r.channel) ? `<span class="ltag">${esc(shortChan(r.channel))}</span>` : "";
  const sub = r ? [r.label ? prov : "", r.text].filter(Boolean).join(" · ") : "", full = ix.full.get(i);
  return `<div class="lr ${st}${!rng && Math.abs(off) < 5e-4 ? " at" : ""}" data-idx="${i}" title="${esc(r?.msg || sub)}">
    <div class="lo"><b>${rng && off >= 60 ? `+${fmtDur(off)}` : fmtSec(off)}</b><span>${fmtMs(ts)}</span></div>
    <div class="lx"><div>${r ? `${r.eid === "" ? "" : eidTag(r.eid, r.provider, "mono")} ${esc(r.label || prov)}${log}` : "&nbsp;"}</div><div class="lt">${r ? esc(sub) || "&nbsp;" : "…"}</div></div></div>${
    !ix.open.has(i) ? "" : !full ? '<pre class="data lpre">Loading…</pre>' : `<div class="lmsg${full.msg ? "" : " none"}">${esc(full.msg || "No message text for this event")}</div>
    <pre class="data lpre">${esc(JSON.stringify(full.data, null, 1))}</pre>`}`;
}
let rowsBusy = false;
async function getRows(ix, query, want) {
  if (rowsBusy) return;   // one request at a time: when it lands, the next frame asks for whatever is still missing
  rowsBusy = true;
  try {
    const rows = await api(`/api/cases/${encodeURIComponent(ix.cid)}/rows?${query}`);
    if (ix.rows.size > 20000) ix.rows.clear();   // a few lists' worth; the ones in view come back in the next request
    rows.forEach((r) => ix.rows.set(r.idx, r));
    want.forEach((i) => { if (!ix.rows.has(i)) ix.rows.set(i, { idx: i, eid: "", level: 4, provider: "", channel: "", label: "(not found)", text: "", state: "" }); });
  } catch (e) { toast(e.message); return; } finally { rowsBusy = false; }
  if (S.ix === ix) queueLogs();
}
function fetchRows(ix, lo, hi) {   // plus a block either side, so a drag finds the next rows already here
  const a = Math.max(0, (Math.floor(lo / CHUNK) - 1) * CHUNK), b = Math.min(ix.ts.length, a + 16 * CHUNK, (Math.floor(hi / CHUNK) + 2) * CHUNK);
  getRows(ix, `from=${a}&to=${b}`, Array.from({ length: b - a }, (_, j) => a + j));
}
function fetchIds(ix, ids) { ids = ids.slice(0, 2 * CHUNK); getRows(ix, `ids=${ids.join(",")}`, ids); }
async function loadFull(ix, i) {
  try { const [e] = await api(`/api/cases/${encodeURIComponent(ix.cid)}/events?around=${i}&n=0`); ix.full.set(i, { msg: e?.msg || "", data: e?.data ?? {} }); }
  catch (err) { ix.full.set(i, { msg: "", data: { error: err.message } }); }
  if (S.ix === ix) renderLogs();
}

/* ------------------------------------------------------------------ drive */
/* a drive's card: what Windows' inventory event (Partition 1006) calls each field, in words and in the order a claim asks */
const BUS = { 1: "SCSI", 3: "ATA", 7: "USB", 8: "RAID", 10: "SAS", 11: "SATA", 12: "SD", 13: "MMC", 14: "Virtual", 16: "Storage Spaces", 17: "NVMe", 19: "UFS" };
function diskFacts(d) {
  const gb = +d.Capacity / 1e9, maker = d.Manufacturer && !/^(nvme|ata|usb)$/i.test(d.Manufacturer.trim()) && !(d.Model || "").includes(d.Manufacturer) ? d.Manufacturer : "";
  const known = ["Model", "first_seen", "source", "highlight", "Vendor", "Manufacturer", "Revision", "SerialNumber", "Capacity", "BusType", "DiskNumber"];
  return [["Made by", maker], ["Firmware", d.Revision], ["Serial number", d.SerialNumber], ["Capacity", gb >= 1 ? `${Math.round(gb).toLocaleString()} GB` : d.Capacity],
    ["Connection", BUS[d.BusType] || d.BusType], ["Disk number", d.DiskNumber], ...Object.entries(d).filter(([k]) => !known.includes(k))].filter(([, v]) => v != null && v !== "");
}
/* whether a drive event is on this drive: by its serial number when two drives share a name, else by the name; an event
   that names only the maker belongs to that maker's drive when there is one */
function onDrive(e, d, disks) {
  if (e.dev_sn && d.SerialNumber) return e.dev_sn.trim() === String(d.SerialNumber).trim();
  if (!e.dev) return false;
  if (d.Model && (e.dev === d.Model || e.dev.endsWith(` ${d.Model}`))) return true;
  return !!d.Vendor && e.dev === d.Vendor && disks.filter((x) => x.Vendor === d.Vendor).length === 1;
}
function tabDrive() {
  const c = S.c, hv = HV();
  const shows = [["all", "All activity"], ["problems", "Warnings & errors"], ["info", "Normal activity"],
    ...[...new Set(c.storage_events.map((e) => e.state))].filter((s) => s !== "info").map((s) => [s, s])];
  const known = c.storage_events.length && c.storage_events[0].hl !== undefined;
  const whoOpts = [["all", "All drives"], ["hl", `${hv} drive`], ["no", "Other drives"], ["none", "Not identified"]];
  $("#tabBody").innerHTML = `
    ${c.disks.length ? `<div class="grid g3" id="stD" style="margin-bottom:16px">${c.disks.map((d, i) => `<div class="card card-b disk ${d.highlight ? "sam" : ""}">
      <div class="row" style="justify-content:space-between;flex-wrap:nowrap"><span class="muted small">${esc(d.source === "named in storage events" ? "Named in events from" : "First seen")} ${fmt(d.first_seen, false)}</span>${d.highlight ? `<span class="chip sam">${esc(hv)}</span>` : d.Vendor ? `<span class="chip other">${esc(d.Vendor)}</span>` : ""}</div>
      ${known ? `<button class="disk-b" data-d="${i}" aria-pressed="false" title="Show only this drive's events">${esc(d.Model || "Unknown model")}</button>` : `<div class="disk-b">${esc(d.Model || "Unknown model")}</div>`}
      <dl class="kv">${diskFacts(d).map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join("")}</dl>${known ? `<div class="disk-n muted small" data-n="${i}"></div>` : ""}</div>`).join("")}</div>`
      : `<div class="note" style="margin-bottom:16px">No disk inventory events (Partition/Diagnostic 1006) in these logs — add that log to see model, firmware and serial, and to tie disk events to a drive by disk number.</div>`}
    <div class="card"><div class="card-h"><h3>Drive activity <span class="muted small" id="stN"></span></h3>
      <div class="row">${searchBox("stQ")}${known ? `<label class="muted small">Drive <select id="stW">${whoOpts.map(([v, l]) => `<option value="${v}">${esc(l)}</option>`).join("")}</select></label>` : ""}
        <label class="muted small">Show <select id="stF">${shows.map(([v, l]) => `<option value="${v}">${esc(l)}</option>`).join("")}</select></label></div></div>
      ${known ? `<div class="card-b" style="padding-bottom:0"><div class="dsum" id="stS"></div></div>` : ""}
      <div class="tbl-wrap" style="max-height:calc(100vh - 420px)"><table class="t" id="stT"></table></div></div>`;
  const many = c.disks.filter((d) => d.highlight).length > 1;      // two of the highlighted vendor's: then which one is said too
  const where = (e) => (e.dev ? [(many || !isHl(e.hl)) && e.dev, e.dev_basis].filter(Boolean).join(" · ") : "not identified");
  const mine = c.disks.map((d) => new Set(c.storage_events.filter((e) => onDrive(e, d, c.disks))));
  const draw = () => {
    const f = $("#stF").value, w = $("#stW")?.value || "all", m = matcher(S.v.stQ), pick = mine[S.v.stD];
    $$("#stD .disk").forEach((el, i) => {
      const on = i === S.v.stD, all = [...mine[i]], bad = all.filter((e) => e.state !== "info").length;
      el.classList.toggle("on", on); el.querySelector("button")?.setAttribute("aria-pressed", on);
      const n = el.querySelector(".disk-n");
      if (n) n.textContent = `${all.length.toLocaleString()} event${all.length === 1 ? "" : "s"}, ${bad.toLocaleString()} warnings or errors · ${on ? "click for all drives" : "click to show"}`;
    });
    const rows = c.storage_events.filter((e) => (!pick || pick.has(e)) && (f === "all" || (f === "problems" ? e.state !== "info" : e.state === f)) &&
      (w === "all" || (w === "hl" ? isHl(e.hl) : w === "no" ? e.hl === "no" : !e.hl)) &&
      (!m || m([e.eid], `${e.label} ${e.provider} ${e.dev || ""} ${e.dev_basis || ""} ${e.channel}`))).reverse();   // latest first
    $("#stN").textContent = rows.length < c.storage_events.length ? `${rows.length.toLocaleString()} of ${c.storage_events.length.toLocaleString()}` : "";
    const n = (hl) => rows.filter((e) => (e.hl || "") === hl).length;
    if (known) $("#stS").innerHTML = [["yes", "sam", hv, "named, or mapped by disk number"], ["probably", "samp", hv, "names no drive, and it is the only one in the log"],
      ["no", "other", "other drive"], ["", "nodata", "not identified"]].map(([hl, cls, l, t]) => [n(hl), cls, l, t]).filter(([k]) => k)
      .map(([k, cls, l, t]) => `<span class="chip ${cls}">${esc(l)}</span><b>${k.toLocaleString()}</b>${t ? `<span class="muted">${t}</span>` : ""}`).join("");
    pageRows($("#stT"), `<thead><tr><th title="Latest first">Time (${tzLabel()}) ↓</th><th>ID</th><th>Meaning</th><th>Provider</th><th>Drive</th><th>Log</th><th>State</th><th>Near</th></tr></thead>`, rows, (e) => `
      <tr class="click ${e.state === "info" ? "info" : isHl(e.hl) ? "sam" : ""}" data-idx="${e.idx}"><td style="white-space:nowrap">${fmt(e.time)}</td><td class="mono">${eidTag(e.eid, e.provider)}</td><td>${esc(e.label)}</td>
        <td>${esc(e.provider.replace("Microsoft-Windows-", ""))}</td>
        <td>${known ? `<span class="chips">${devBadge(e)}<span class="muted small">${esc(where(e))}</span></span>` : '<span class="muted small">re-run to identify</span>'}</td>
        <td class="muted small">${esc(shortChan(e.channel))}</td><td>${stateChip(e.state)}</td><td class="near">${nearCell(tsOf(e.time))}</td></tr>`,
      pick && !m ? `${f === "all" ? "No events" : f === "problems" ? "No warnings or errors" : "No events of this kind"} on this drive.${f === "all" || !pick.size ? "" : " Set Show to All activity to see its other events."}`
        : f === "all" && !m ? "No drive events in these logs." : "No drive events match.");
  };
  onRows($("#stT"), (r) => openContext(r.dataset.idx, "Storage event"));
  if (known && $("#stD")) $("#stD").onclick = (ev) => {      // a drive's card: only its events; again: every drive's
    const el = ev.target.closest(".disk"); if (!el || String(getSelection())) return;
    const i = $$("#stD .disk").indexOf(el);
    S.v.stD = S.v.stD === i ? null : i;
    if ($("#stW")) $("#stW").value = S.v.stW = "all";
    draw();
  };
  S.v.stF ??= stProblems(c) ? "problems" : "all";      // what went wrong first; its routine activity is one choice away
  bind(["stQ", "stF", "stW"], draw);
  $("#stW")?.addEventListener("change", () => { S.v.stD = null; draw(); });      // the list's own choice of drive
  draw();
}

/* ------------------------------------------------------------------ apps & updates */
function tabSoftware() {
  const c = S.c, evs = c.software_events;
  if (!evs) { $("#tabBody").innerHTML = '<div class="note">Re-run the analysis to see app, update and service events for this case.</div>'; return; }
  const show = [["problems", "Problems & restarts"], ["all", "Everything"], ["app", "App crashes & hangs"], ["update", "Windows Update"],
    ["install", "Installers"], ["service", "Services"], ["system", "Drivers, memory, power"]];
  const noApp = !(c.channels || []).some((ch) => ch.kind === "application");
  $("#tabBody").innerHTML = `
    ${noApp ? '<div class="flagbox warn" style="margin-bottom:12px">' + ICON.warn + '<span>No Application log in this case — app crashes, hangs and installer events are not visible. Only System-log events (Windows Update, services, display driver) are checked.</span></div>' : ""}
    <div class="card"><div class="card-h"><h3>App, update &amp; service events <span class="muted small" id="swN"></span></h3>
      <div class="row">${searchBox("swQ")}<label class="muted small">Show <select id="swF">${show.map(([v, l]) => `<option value="${v}">${esc(l)}</option>`).join("")}</select></label></div></div>
      <div class="card-b" style="padding-bottom:0"><div class="muted small">Crashes, hangs, Windows Update, installers and service failures. Click a power cycle under <b>Near</b> to see what triggered it.</div></div>
      <div class="tbl-wrap" style="max-height:calc(100vh - 380px)"><table class="t" id="swT"></table></div></div>`;
  const draw = () => {
    const f = $("#swF").value, m = matcher(S.v.swQ);
    const rows = evs.filter((e) => (f === "all" || (f === "problems" ? e.state !== "info" || ["restart", "reboot"].includes(e.kind) : e.group === f)) &&
      (!m || m([e.eid], `${e.label} ${e.subject || ""} ${e.detail || ""} ${e.provider} ${e.channel}`))).reverse();   // latest first
    $("#swN").textContent = rows.length < evs.length ? `${rows.length.toLocaleString()} of ${evs.length.toLocaleString()}` : "";
    pageRows($("#swT"), `<thead><tr><th title="Latest first">Time (${tzLabel()}) ↓</th><th>ID</th><th>What</th><th>App / update / service</th><th>Source</th><th>Severity</th><th>Near</th></tr></thead>`, rows, (e) => `
      <tr class="click" data-idx="${e.idx}"><td style="white-space:nowrap">${fmt(e.time)}</td><td class="mono">${eidTag(e.eid, e.provider)}</td><td>${esc(e.label)}</td>
        <td>${esc(e.subject || "")}${e.detail ? `<div class="muted small">${esc(e.detail)}</div>` : ""}</td>
        <td class="muted small">${esc(e.provider.replace("Microsoft-Windows-", ""))} · ${esc(shortChan(e.channel))}</td><td>${stateChip(e.state)}</td>
        <td class="near">${nearCell(tsOf(e.time))}</td></tr>`,
      m && f !== "all" ? "No match here — try Show: Everything." : "Nothing of this kind was logged.");
  };
  onRows($("#swT"), (r) => openContext(r.dataset.idx, "App / update event"));
  bind(["swQ", "swF"], draw); draw();
}

/* ------------------------------------------------------------------ references: what each event ID means */
/* the reference is one small list for every case, loaded once; the event IDs in the open case come once per case.
   A lookup is one Map get, a search one pass over a few hundred lines */
const REF_LOGS = [["s", "System"], ["a", "Application"], ["p", "Storport"]];
const refKey = (p, e) => `${String(p).toLowerCase()}|${e}`;
const eidTag = (eid, prov, cls = "") => `<b class="eid ${cls}" data-p="${esc(prov)}" title="What does ${eid} mean?">${eid}</b>`;
let REF = null;
function loadRef() {
  REF = REF || api("/api/reference").then((rows) => {
    const list = rows.map(([k, p, eid, title, text, use, learned]) => {
      const [a, b] = String(eid).split("-").map(Number);
      return { k, p, eid, title, text, use, learned, provs: p.split("|"), ids: b ? Array.from({ length: b - a + 1 }, (_, i) => a + i) : [a],
        q: `${eid} ${p} ${title} ${text}`.toLowerCase() };
    });
    const by = new Map();
    list.forEach((r) => r.provs.forEach((p) => r.ids.forEach((i) => by.set(refKey(p, i), r))));
    return { list, by };
  });
  REF.catch(() => (REF = null));
  return REF;
}
function loadIds() {
  const cid = S.c.id;
  if (S.ids?.cid !== cid) {
    const p = api(`/api/cases/${encodeURIComponent(cid)}/ids`).then((rows) => {
      const by = new Map();   // one per provider and ID, the logs it is in added up
      rows.forEach((s) => { const k = refKey(s.p, s.e), o = by.get(k); by.set(k, !o ? s : { ...o, n: o.n + s.n, er: o.er + s.er, wa: o.wa + s.wa }); });
      return { rows, by };
    });
    S.ids = { cid, p };
    p.catch(() => { if (S.ids?.p === p) S.ids = null; });
  }
  return S.ids.p;
}
const plural = (n, w) => `${n.toLocaleString()} ${w}${n === 1 ? "" : "s"}`;
/* what an ID means: the reference's words and what LENS uses it for, then - when the case has it - how often, first and
   last (a click shows it on the timeline), what the drive's driver said and the message Windows wrote */
function refBody(r, s) {
  const use = r?.use || s?.u;
  return `${r?.learned ? '<div class="rline"><b>Meaning</b><span><span class="chip ai">learned by the AI</span> The AI wrote this meaning. Whether the event counts is shown in the AI panel, under Learning: you can count or reject it there</span></div>' : ""}${r ? `<p class="rtext">${esc(r.text)}</p>` : `<p class="rtext muted">Not in LENS's reference yet${s?.m ? " — Windows' own words for it are below." : ", and Windows gave no message for it here: open one of these events to see its fields."}</p>`}
    ${use ? `<div class="rline"><b title="What LENS uses it for: the tab it feeds and what it counts as there">Used for</b><span>${esc(use)}</span></div>` : ""}
    ${s ? `<div class="rline"><b>In this case</b><span>${plural(s.n, "event")}${s.er ? ` · <em class="bad">${plural(s.er, "error")}</em>` : ""}${s.wa ? ` · <em class="warn">${plural(s.wa, "warning")}</em>` : ""}<br>
      <span class="nw">${s.n > 1 ? "first" : "at"} <a class="rjump" data-t="${esc(s.ft)}" title="Show it on the timeline">${fmt(s.ft)}</a></span>${s.n > 1 ? ` · <span class="nw">last <a class="rjump" data-t="${esc(s.lt)}" title="Show it on the timeline">${fmt(s.lt)}</a></span>` : ""}</span></div>`
      : S.c ? '<div class="rline"><b>In this case</b><span class="muted">not logged</span></div>' : ""}
    ${s?.said ? `<div class="rline"><b>Driver said</b><span>${s.said.map(([t, n]) => `${esc(t)} <i>× ${n.toLocaleString()}</i>`).join(" · ")}${s.kinds > s.said.length ? ` · <i>${s.kinds - s.said.length} more</i>` : ""}</span></div>` : ""}
    ${s?.m ? `<div class="lmsg" title="What Windows wrote for ${s.er || s.wa ? "the worst" : "the first"} of them">${esc(s.m)}</div>` : ""}`;
}
/* the shown ID's meaning, next to it */
function closeRefPop() { const p = $("#refPop"); if (p) { p.classList.remove("open"); p._for = null; } }
async function showRefPop(el) {
  const pop = $("#refPop"), prov = el.dataset.p, eid = +el.textContent.trim(), key = refKey(prov, eid);
  if (pop._for === el) return closeRefPop();
  pop._for = el;
  const head = (r) => `<div class="rp-h"><b class="mono">${eid}</b><span>${esc(r?.title || "Event " + eid)}</span><span class="muted small">${esc(prov.replace("Microsoft-Windows-", ""))}</span></div>`;
  pop.innerHTML = head() + '<div class="muted small">Loading…</div>';
  placePop(pop, el);
  try {
    const [ref, ids] = await Promise.all([loadRef(), S.c ? loadIds().catch(() => null) : null]);
    if (pop._for !== el) return;   // another one was clicked meanwhile
    const r = ref.by.get(key), s = ids?.by.get(key), k = r?.k || ids?.rows.find((x) => refKey(x.p, x.e) === key)?.k || "s";
    pop.innerHTML = `${head(r)}${refBody(r, s)}${S.c ? `<a class="rgo" data-k="${k === "o" ? "p" : k}" data-q="${eid}" data-key="${esc(key)}">References ›</a>` : ""}`;
    placePop(pop, el);
  } catch (e) { if (pop._for === el) pop.innerHTML = head() + `<div class="muted small">${esc(e.message)}</div>`; }
}
function placePop(pop, el) {
  const r = el.getBoundingClientRect(), w = Math.min(400, innerWidth - 24);
  pop.style.width = `${w}px`; pop.classList.add("open");
  const h = pop.offsetHeight, below = r.bottom + 6 + h <= innerHeight - 12;
  pop.style.left = `${Math.min(innerWidth - w - 12, Math.max(12, r.left - 14))}px`;
  pop.style.top = `${below ? r.bottom + 6 : Math.max(12, r.top - 6 - h)}px`;
}
/* the timeline's line at this moment, with the three logs around it */
function showOnTimeline(t) {
  closeRefPop(); closeDrawer();
  const tl = (S.tl = S.tl || {});
  tl.range = null; tl.cur = t; tl.view = "line";
  if (tl.t0 != null && (t < tl.t0 || t > tl.t1)) { const h = (tl.t1 - tl.t0) / 2; tl.t0 = t - h; tl.t1 = t + h; }
  S.tab = "timeline"; renderCase();
}
function tabRefs() {
  const lg = S.v.refLog || "s";
  $("#tabBody").innerHTML = `
    <div class="row" style="margin-bottom:12px">
      ${REF_LOGS.map(([k, l]) => `<button class="fchip ${lg === k ? "on" : ""}" data-k="${k}">${l}<span class="badge" id="refN-${k}"></span></button>`).join("")}
      <div class="row tools"><span class="muted small" id="refC"></span>${searchBox("refQ")}</div>
    </div>
    <div class="card"><div class="tbl-wrap" style="max-height:calc(100vh - 290px)"><table class="t" id="refT"><tbody><tr><td class="empty">Loading the reference…</td></tr></tbody></table></div></div>`;
  $$(".fchip[data-k]").forEach((b) => (b.onclick = () => { S.v.refLog = b.dataset.k; tabRefs(); }));
  let data = null;
  bind(["refQ"], () => data && drawRefs(...data));
  $("#refT").onclick = (ev) => {
    if (ev.target.closest("tr.rfold")) { S.v.refMore = !S.v.refMore; return data && drawRefs(...data); }
    const j = ev.target.closest(".rjump"); if (j) return showOnTimeline(tsOf(j.dataset.t));
    const tr = ev.target.closest("tr.click"); if (!tr) return;
    const next = tr.nextElementSibling;
    if (next?.classList.contains("rdet")) { next.remove(); tr.classList.remove("open"); return; }
    const x = S.refRows?.get(tr.dataset.key); if (!x) return;
    tr.classList.add("open");
    tr.insertAdjacentHTML("afterend", `<tr class="rdet"><td colspan="4">${refBody(x.r, x.s)}</td></tr>`);
  };
  Promise.all([loadRef(), loadIds()]).then((d) => { if (S.tab === "refs" && $("#refT")) { data = d; drawRefs(...d); } })
    .catch((e) => { if ($("#refT")) $("#refT").innerHTML = `<tr><td class="empty">${esc(e.message)}</td></tr>`; });
}
/* one log at a time: the IDs in this case first - errors, then warnings, then the most frequent - then the reference's
   other IDs for that log, folded. A search looks through all three logs; their counts say where the matches are */
function drawRefs(ref, ids) {
  const lg = S.v.refLog || "s", m = matcher(S.v.refQ);
  const mine = ids.rows.map((s) => { const r = ref.by.get(refKey(s.p, s.e)); return { s, r, k: s.k === "o" ? r?.k || "p" : s.k, key: `${s.k}|${refKey(s.p, s.e)}` }; });
  const used = new Set(mine.map((x) => x.r));
  const rest = ref.list.filter((r) => !used.has(r)).map((r, i) => ({ r, k: r.k, key: `r${i}` }));
  const hit = (x) => !m || (x.s ? m([x.s.e], `${x.s.e} ${x.s.p} ${x.r?.title || ""} ${x.r?.text || ""} ${x.s.m || ""} ${(x.s.said || []).map((y) => y[0]).join(" ")}`) : m(x.r.ids, x.r.q));
  const all = [...mine, ...rest].filter(hit);
  REF_LOGS.forEach(([k]) => ($(`#refN-${k}`).textContent = (m ? all : mine).filter((x) => x.k === k).length));
  const sev = (s) => (s.er ? 2 : s.wa ? 1 : 0);
  const a = all.filter((x) => x.k === lg && x.s).sort((p, q) => sev(q.s) - sev(p.s) || q.s.n - p.s.n);
  const b = all.filter((x) => x.k === lg && !x.s).sort((p, q) => p.r.ids[0] - q.r.ids[0]);
  /* the reference's other IDs are folded into one row at the end, opened on a click; a search shows its matches in them */
  const fold = !m && b.length > 0, open = !fold || S.v.refMore;
  const sep = b.length ? [{ sep: a.length ? `Not in this case · ${b.length}` : `None in this case · ${b.length} known`, fold }] : [];
  const rows = [...a, ...sep, ...(open ? b : [])];
  S.refRows = new Map(rows.filter((x) => !x.sep).map((x) => [x.key, x]));
  $("#refC").textContent = m ? `${all.length} found` : `${a.length} in this case · ${b.length} more known`;
  const else_ = m && all.length ? ` — ${REF_LOGS.filter(([k]) => k !== lg && all.some((x) => x.k === k)).map(([, l]) => l).join(", ")} has some` : "";
  pageRows($("#refT"), `<thead><tr><th>ID</th><th>Source</th><th>What it means</th><th class="rn">In this case</th></tr></thead>`, rows, refRow,
    m ? `No match in this log${else_}.` : "No IDs for this log.");
  const want = S.refOpen && rows.find((x) => !x.sep && (x.s ? refKey(x.s.p, x.s.e) === S.refOpen : x.r === ref.by.get(S.refOpen)));
  S.refOpen = null;
  const tr = want && $(`#refT tr.click[data-key="${CSS.escape(want.key)}"]`);
  if (tr) { tr.click(); tr.scrollIntoView({ block: "center" }); }
}
/* how many: the count, and how many of them were errors or warnings - just that when it is all of them */
function refCount(s) {
  const [n, cls, w] = s.er ? [s.er, "error", "error"] : s.wa ? [s.wa, "warning", "warning"] : [0];
  const chip = n ? `<span class="chip ${cls}">${plural(n, w)}</span>` : "";
  return n === s.n ? chip : `${s.n.toLocaleString()}${chip ? " " + chip : ""}`;
}
function refRow(x) {
  if (x.sep) return `<tr class="rsep${x.fold ? " rfold" : ""}"><td colspan="4">${esc(x.sep)}${x.fold ? `<span class="rtog">${S.v.refMore ? "Hide ▴" : "Show ▾"}</span>` : ""}</td></tr>`;
  const { r, s } = x, prov = (s ? s.p : r.provs.join(" / ")).replace(/Microsoft-Windows-/g, "");
  const what = r ? `<div>${esc(r.title)}${r.learned ? ' <span class="chip ai" title="Learned by the AI">AI</span>' : ""}</div><div class="muted small">${esc(r.text)}</div>`
    : `<div>${s.m ? esc(s.m.split("\n")[0]) : '<span class="muted">No description yet</span>'}</div><div class="muted small">${s.m ? "What Windows says — not in the reference yet" : "Open one of these events to see its fields"}</div>`;
  return `<tr class="click ${s ? "" : "rk"}" data-key="${esc(x.key)}"><td class="mono"><b>${s ? s.e : esc(String(r.eid).replace("-", "–"))}</b></td>
    <td class="muted small rp">${esc(prov)}</td><td class="rm">${what}</td>
    <td class="rn">${s ? refCount(s) : '<span class="muted">—</span>'}</td></tr>`;
}

/* ------------------------------------------------------------------ data quality */
/* Windows' wording of the events: where it stands, in a sentence */
function wordsText() {
  const w = S.words?.cid === S.c.id ? S.words : {};
  return { done: `Windows' wording was added for ${(w.added || 0).toLocaleString()} events${w.seconds != null ? ` in ${w.seconds} s` : ""}.`,
    failed: `Windows' wording could not be added: ${w.why || "no reason given"}.`, todo: "Windows' wording is still being added.",
    reading: "Windows' wording is still being added." }[w.state] || "";
}
function tabQuality() {
  const c = S.c, g = c.integrity;
  const checks = [];
  checks.push(g.missing_channels.length ? ["warn", `Missing log(s): <b>${esc(g.missing_channels.join(", "))}</b>`, "Ask the customer for these; related checks are limited without them."]
    : ["ok", "System, Application and Storport logs are all present", ""]);
  if (g.unreadable_files.length) checks.push(["warn", `${g.unreadable_files.length} file(s) could not be read`, g.unreadable_files.map((f) => `${esc(f.file)}: ${esc(f.error)}`).join("<br>")]);
  const others = g.other_computers || [], fixes = g.time_fixes || [];
  if (others.length) checks.push(["warn", `Logs from ${others.length} other PC${others.length > 1 ? "s" : ""} left out`, others.map((o) => `${esc(o.computer)}: ${o.events.toLocaleString()} events`).join("<br>") + "<br>A power cycle can't be built from two PCs' logs: analyse each PC on its own."]);
  if ((g.renamed || []).length) checks.push(["info", `The PC was also logged as ${g.renamed.map(esc).join(", ")}`, "The same PC under another name earlier (renamed, or joined to a domain): its events are kept."]);
  if (g.duplicates) checks.push(["info", `${g.duplicates.toLocaleString()} duplicate event${g.duplicates > 1 ? "s" : ""} counted once`, "The same events were given twice: a log and its copy, or an archive overlapping the live log."]);
  if (fixes.length) checks.push(["info", `Clock wrong at ${fixes.length} boot${fixes.length > 1 ? "s" : ""}: times corrected`, fixes.map((x) => `Boot at ${fmt(x.time)}: ${x.events} event${x.events > 1 ? "s" : ""} moved by ${esc(x.delta)}${x.other_logs ? "" : " (System log only: the other logs' times there can't be told apart)"}`).join("<br>") + "<br>Windows corrected the clock after the boot; each moved event keeps the time it was logged with (TimeAsLogged)."]);
  if (g.filtered) checks.push(["warn", "The System log looks filtered", "It holds errors and warnings but none of the ordinary events Windows writes all day. Shutdowns and starts are ordinary events: ask for the whole log."]);
  if ((g.cut_files || []).length) checks.push(["warn", `${g.cut_files.length} file${g.cut_files.length > 1 ? "s" : ""} damaged or cut short`, g.cut_files.map((f) => `${esc(f.file)}: ${esc(f.error || "read up to where it breaks off")}`).join("<br>")]);
  const bc = g.boot_check;
  if (bc?.readings) checks.push(bc.off.length ? ["warn", `Windows' own uptime counter disagrees with ${bc.off.length} start${bc.off.length > 1 ? "s" : ""}`, `${bc.agree.toLocaleString()} of ${bc.readings.toLocaleString()} readings (event 6013) agree with the starts LENS found.`]
    : ["ok", `Self-check passed: Windows' own uptime counter agrees with the starts LENS found (${bc.agree.toLocaleString()} of ${bc.readings.toLocaleString()} readings)`, ""]);
  checks.push(g.record_gaps.length ? ["warn", `${g.record_gaps.reduce((a, x) => a + x.missing, 0)} event records missing in ${g.record_gaps.length} gap(s)`, "Events inside these gaps are lost; verdicts near them are marked undetermined or lower confidence."]
    : ["ok", "No missing records (record IDs are continuous)", ""]);
  checks.push(g.clears.length ? ["warn", `Log cleared ${g.clears.length} time(s)`, g.clears.map((x) => fmt(x.time)).join(", ")] : ["ok", "Logs were not cleared", ""]);
  checks.push(g.time_changes.length ? ["warn", `System clock changed ${g.time_changes.length} time(s)`, g.time_changes.map((x) => `${fmt(x.time)}: ${esc(x.delta)} ${x.process ? "by " + esc(x.process.split("\\").pop()) : ""}`).join("<br>")]
    : ["ok", "No significant clock changes", ""]);
  if (g.clock_backwards.length) checks.push(["warn", `Time goes backwards ${g.clock_backwards.length} time(s) in record order`, "Check timestamps around these records."]);
  checks.push(g.unexplained_gaps.length ? ["info", `${g.unexplained_gaps.length} long quiet period(s) inside a boot session`, g.unexplained_gaps.slice(0, 8).map((x) => `${fmt(x.start)} → ${fmt(x.end)} (${esc(x.duration)})`).join("<br>") + "<br>Nothing was logged there, no sleep either: the log does not show whether the PC was idle or asleep."]
    : ["ok", "No unexplained quiet periods", ""]);
  $("#tabBody").innerHTML = `
    <div class="grid g2">
      <div class="card"><div class="card-h"><h3>Checks</h3></div><div class="card-b" style="padding-top:4px;padding-bottom:4px">
        ${checks.map(([s, t, d]) => `<div class="qitem ${s}">${ICON[s]}<div><div>${t}</div>${d ? `<div class="muted small" style="margin-top:2px">${d}</div>` : ""}</div></div>`).join("")}</div></div>
      <div class="card"><div class="card-h"><h3>Log coverage</h3></div><div class="tbl-wrap"><table class="t">
        <thead><tr><th>Log</th><th>Events</th><th>From</th><th>To</th></tr></thead><tbody>
        ${c.channels.map((ch) => `<tr><td title="${esc(ch.channel)}">${esc(shortChan(ch.channel))}</td><td>${ch.events.toLocaleString()}</td><td style="white-space:nowrap">${fmt(ch.start, false)}</td><td style="white-space:nowrap">${fmt(ch.end, false)}</td></tr>`).join("")}
        </tbody></table></div>
        <div class="card-h" style="border-top:1px solid var(--line-2)"><h3>Files</h3></div><div class="tbl-wrap"><table class="t"><thead><tr><th>File</th><th>Events</th><th title="Events whose message (Event Viewer's General text) was read">With message</th><th>Read with</th></tr></thead><tbody>
        ${c.sources.map((s) => `<tr><td class="mono" title="${esc(s.path)}">${esc(s.file)}</td><td>${s.error ? `<span style="color:var(--bad)">error</span>` : s.events.toLocaleString()}</td><td>${s.messages == null || s.error ? "—" : s.messages.toLocaleString()}</td><td class="muted">${esc(s.reader || "—")}</td></tr>`).join("")}
        </tbody></table></div>
        ${c.analysis_seconds != null ? `<div class="muted small pad">Analysed in ${c.analysis_seconds} s${c.read_seconds != null ? `, ${c.read_seconds} s of it reading the files` : ""}. ${esc(wordsText())}</div>` : ""}
        ${c.skipped_files ? `<div class="muted small pad">${c.skipped_files.toLocaleString()} other log${c.skipped_files > 1 ? "s" : ""} in the folder skipped — only System, Application, Storport and Partition are read from a folder.</div>` : ""}</div>
    </div>
    ${g.record_gaps.length ? `<div class="card" style="margin-top:16px"><div class="card-h"><h3>Record gaps</h3></div><div class="tbl-wrap"><table class="t">
      <thead><tr><th>Log</th><th>Missing</th><th>After record</th><th>Before record</th><th>Between</th></tr></thead><tbody>
      ${g.record_gaps.map((x) => `<tr><td>${esc(shortChan(x.channel))}</td><td><b>${x.missing}</b></td><td class="mono">${x.after_rid}</td><td class="mono">${x.before_rid}</td><td>${fmt(x.start)} → ${fmt(x.end)}</td></tr>`).join("")}
      </tbody></table></div></div>` : ""}`;
}

/* ------------------------------------------------------------------ boot */
function applyTheme(t) { document.documentElement.dataset.theme = t; store.set("theme", t); }
/* whatever a mouse can click the keyboard can reach: cards and links without an address are buttons, rows open with
   Enter. Marked as they are drawn. A button drawn again after its own key press gets the focus back */
const CLICKABLE = "a:not([href]), .tile[data-f], .case-item, .hbar.trig, .cov[data-ch], .wrow, .lr, tr.click, tr.rfold, th[data-sort], #brandHome";
function keyboard() {
  const mark = (x) => { if (x.hasAttribute("tabindex")) return; x.tabIndex = 0; if (!/^(TR|TH)$/.test(x.tagName)) x.setAttribute("role", "button"); };
  new MutationObserver((ms) => ms.forEach((m) => m.addedNodes.forEach((n) => {
    if (!(n instanceof HTMLElement)) return;
    if (n.matches(CLICKABLE)) mark(n);
    $$(CLICKABLE, n).forEach(mark);
  }))).observe(document.body, { childList: true, subtree: true });
  document.addEventListener("keydown", (e) => {
    if ((e.key !== "Enter" && e.key !== " ") || !e.target.matches?.(CLICKABLE)) return;
    e.preventDefault(); e.target.click();
  });
  document.addEventListener("click", (e) => {
    const el = e.detail === 0 && e.target.closest?.("button, a, [tabindex]"); if (!el) return;   // detail 0: a key, not the mouse
    const same = (x) => x.className.split(" ")[0] === el.className.split(" ")[0] && x.id === el.id && JSON.stringify(x.dataset) === JSON.stringify(el.dataset);
    setTimeout(() => { if (!el.isConnected && document.activeElement === document.body) $$(el.localName).find(same)?.focus(); });
  }, true);
}
async function init() {
  keyboard();
  // no longer kept: the last paths typed on the home screen, SMART check inputs
  try { Object.keys(localStorage).filter((k) => k === "wela.paths" || k.startsWith("wela.smart.")).forEach((k) => localStorage.removeItem(k)); } catch { /* ignore */ }
  const theme = store.get("theme", matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
  applyTheme(theme);
  $("#themeBtn").onclick = () => { applyTheme(document.documentElement.dataset.theme === "dark" ? "light" : "dark"); if (S.tab === "timeline" && S.c) drawTimeline(); };
  $("#tzSelect").value = store.get("tz", "0");
  $("#tzSelect").onchange = () => { store.set("tz", $("#tzSelect").value); S.c ? renderCase() : renderHome(); };
  $("#brandHome").onclick = renderHome; $("#newBtn").onclick = renderHome;
  $("#drawerBack").onclick = closeDrawer;
  document.addEventListener("keydown", (e) => {
    if (e.key !== "Escape") return;
    if ($("#refPop.open")) closeRefPop(); else if ($("#dlg.open")) closeExport(); else if ($("#lcBox.max")) logsMax(false); else closeDrawer();
  });
  $("#dlgBack").onclick = closeExport;
  /* an event ID anywhere: a click shows what it means (and does not open its row); a click elsewhere closes it */
  document.addEventListener("click", (ev) => {
    const el = ev.target.closest(".eid");
    if (el) { ev.preventDefault(); ev.stopPropagation(); return showRefPop(el); }
    if (!ev.target.closest("#refPop")) closeRefPop();
  }, true);
  addEventListener("scroll", (ev) => { if (!$("#refPop").contains(ev.target)) closeRefPop(); }, true);
  addEventListener("resize", closeRefPop);
  $("#refPop").onclick = (ev) => {
    const j = ev.target.closest(".rjump"); if (j) return showOnTimeline(tsOf(j.dataset.t));
    const g = ev.target.closest(".rgo"); if (!g) return;
    S.v.refLog = g.dataset.k; S.v.refQ = g.dataset.q; S.refOpen = g.dataset.key;   // the References tab, on this ID, opened
    closeRefPop(); closeDrawer(); S.tab = "refs"; renderCase();
  };
  document.addEventListener("keydown", (e) => {   // timeline: ← → move the line to the previous / next event, or a range by its length
    if ((e.key !== "ArrowLeft" && e.key !== "ArrowRight") || S.tab !== "timeline" || !$("#tlcur") || $("#drawer").classList.contains("open")
      || /^(INPUT|SELECT|TEXTAREA)$/.test(document.activeElement?.tagName || "")) return;
    e.preventDefault(); stepCursor(e.key === "ArrowRight" ? 1 : -1, e.shiftKey);
  });
  /* sign in first: the SECDS username and password, checked by Samsung Jira (auth.js, lens/auth.py); "in" = just
     signed in, null = signed in already. The server answers nothing else before that */
  Auth.gate(async (u, how) => {
    try { S.settings = (await api("/api/config")).settings; } catch { /* defaults */ }
    if (typeof aiStatus === "function") aiStatus();   // the dot on the AI button
    if (Auth.team()) T.mine = store.get("mine", false);
    renderHome();
    teamPulse();
    if (how) toast(`Signed in as ${u.name || u.user}`);
  });
}
const firstName = (u) => (u?.name || "").split(" ")[0];
init();
