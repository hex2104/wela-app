/* LENS - the AI panel (the sparkle button in the top bar), everything AI in one place:
     Summary     the whole case, or the power cycles you choose, with what LENS decided about each (decisions.js)
     Chat        any question about the case, one power cycle of it, or nothing in particular
     Learning    the ML model (retrain, versions), engineers' answers, the new event types: what the AI says, what the logs show
     Connection  CodeMate through the proxy (or OpenCode's program), tested before any case data is sent
   Also the pieces decisions.js shares: cause chips and the answer renderer (short Markdown, citations that point at the
   events). Loaded after app.js. */
"use strict";

const AI = { st: null, view: null, steps: null, report: "", busy: null, form: null, setOpen: null, starting: false,
  chats: {}, about: "case", cycle: "", audience: "technical", text: "", lib: null, learned: null, named: null };
const AI_CAUSE = { drive: ["The drive", "c-drive"], software: ["Software", "c-sw"], user: ["A person", "c-user"],
  power: ["Power", "c-power"], unknown: ["Can't tell", "c-unk"] };
const aiJob = () => crypto.randomUUID?.() || `${Date.now().toString(36)}-${Math.random().toString(36).slice(2)}`;
const aiOpen = () => $("#drawer").classList.contains("open") && !!$("#aiBody");
const aiPct = (c) => (c == null ? "—" : `${Math.round(c * 100)}%`);
const aiCauseWord = (c) => AI_CAUSE[c]?.[0] || c || "—";
const aiCauseChip = (c, p, label) => (c ? `<span class="chip cause ${AI_CAUSE[c]?.[1] || "c-unk"}">${esc(label || aiCauseWord(c))}${p != null ? `<em>${aiPct(p)}</em>` : ""}</span>` : '<span class="muted small">—</span>');
const aiAnyBusy = () => AI.busy || (typeof DEC !== "undefined" && DEC.busy);
const aiUser = () => { const u = typeof Auth !== "undefined" ? Auth.user() : null; return u?.name || u?.user || ""; };
function aiWhen(iso) {
  const t = Date.parse(iso || ""); if (!t) return "";
  const m = Math.round((Date.now() - t) / 60000);
  return m < 1 ? "just now" : m < 60 ? `${m} min ago` : m < 1440 ? `${Math.round(m / 60)} h ago` : fmtTs(t / 1000, false);
}
async function aiCopy(text, what = "Copied") {
  try { await navigator.clipboard.writeText(text); }
  catch { const ta = document.createElement("textarea"); ta.value = text; document.body.appendChild(ta); ta.select(); document.execCommand("copy"); ta.remove(); }
  toast(what);
}

/* ------------------------------------------------------------------ answers: short Markdown, citations, masked names */
/* refs: {E12: {ok, line, idx}, T5: {ok}} from the server; masked: [[token, what it stands for]] (this PC only) */
function aiInline(s, refs, masked) {
  const codes = [];
  let h = esc(s).replace(/`([^`]+)`/g, (_, c) => `\u0000${codes.push(c) - 1}\u0000`);
  const chips = [], keep = (x) => `\u0001${chips.push(x) - 1}\u0001`;      // put in at the end: the AI's text goes on around them
  h = h.replace(/\[((?:[ETS]\d+)(?:\s*[,;]\s*[ETS]\d+)*)\]/g, (_, g) => {
    const ts = g.split(/\s*[,;]\s*/), cyc = ts.filter((t) => t[0] !== "E").map((t) => aiCite(t, refs)).join(", ");
    return keep([cyc, aiEvents(ts.filter((t) => t[0] === "E"), refs)].filter(Boolean).join(" "));
  });
  h = h.replace(/(?<![\w.-])E\d{1,3}(?:(?:,? and |[,;]? )E\d{1,3})*\b(?!\.[SL]\b|-\d)/g, (g) => {      // in the middle of a sentence: by name, too
    const ts = g.match(/E\d+/g), one = new Set(ts.map((t) => (refs?.[t]?.ok ? `${refs[t].src} ${refs[t].eid}` : t))).size === 1 && refs?.[ts[0]]?.ok;
    return one ? keep(aiEvents(ts, refs, true)) : g.replace(/E\d+/g, (t) => (refs?.[t]?.ok ? keep(aiEvents([t], refs, true)) : t));
  });
  h = h.replace(/\[((?:PC|USER|SERIAL)-\d+|USER)\]/g, (m, t) => {
    const hit = (masked || []).find(([k]) => k === `[${t}]`);
    return `<span class="maskt" title="${esc(hit ? `Masked before sending: ${hit[1]}` : "Masked before sending")}">${esc(t)}</span>`;
  });
  h = h.replace(/\*\*([^*]+)\*\*/g, "<b>$1</b>").replace(/(^|[^*\w])\*([^*\n]+)\*(?!\w)/g, "$1<i>$2</i>");
  h = h.replace(/\u0001(\d+)\u0001([.,;:)]*)/g, (_, i, p) => {      // a full stop stays on the line of what it follows
    const x = chips[+i], at = p ? x.lastIndexOf("<button") : -1;
    return at < 0 ? x + p : `${x.slice(0, at)}<span class="nw">${x.slice(at)}${p}</span>`;
  });
  return h.replace(/\u0000(\d+)\u0000/g, (_, i) => `<code>${esc(codes[+i])}</code>`);
}
/* cited events as Windows calls them (Kernel-Power 41): E5 is LENS's own number for its check, and says nothing to a reader. Several of
   one kind are one chip (×2). whole: with what it means, for a sentence that does not say so. Without refs (a summary of many power cycles) a tag cannot be told, and is left out */
function aiEvents(tags, refs, whole) {
  if (!refs) return "";
  const by = new Map();
  [...new Set(tags)].forEach((t) => {
    const r = refs[t], k = r?.ok ? `${r.src}|${r.eid ?? t}` : "bad";
    if (!by.has(k)) by.set(k, []);
    by.get(k).push([t, r]);
  });
  return [...by].map(([k, xs]) => {
    if (k === "bad") return `<span class="cite bad" title="The AI cites an event LENS did not send it">not in the log</span>`;
    const r = xs[0][1], idx = xs.map(([, x]) => x.idx).filter((i) => i != null);
    return `<button type="button" class="cite" data-tag="${xs[0][0]}" ${idx.length ? `data-idx="${idx.join(",")}"` : ""} title="${esc([r.name, ...xs.map(([, x]) => x.line)].filter(Boolean).join("\n"))}\nClick to see it in the list">${whole && r.name ? `${esc(r.name)} · ` : ""}${esc(r.src ? `${r.src} ${r.eid}` : "Event")}${xs.length > 1 ? ` ×${xs.length}` : ""}</button>`;
  }).join(" ");
}
function aiCite(t, refs) {
  const r = refs?.[t];
  return r && !r.ok ? `<span class="cite bad" title="There is no ${t} in this case">${t}</span>` : `<a class="cyc cite-c" data-id="${t}" title="Open ${t}">${t}</a>`;
}
function aiMd(text, refs, masked) {
  const lines = String(text || "").replace(/\r/g, "").split("\n"), out = [];
  let i = 0;
  const inl = (s) => aiInline(s, refs, masked);
  while (i < lines.length) {
    const ln = lines[i];
    if (/^\s*```/.test(ln)) {
      const body = []; i++;
      while (i < lines.length && !/^\s*```/.test(lines[i])) body.push(lines[i++]);
      i++; out.push(`<pre class="data">${esc(body.join("\n"))}</pre>`); continue;
    }
    if (!ln.trim()) { i++; continue; }
    const hd = /^\s*#{1,6}\s+(.*)$/.exec(ln);
    if (hd) { out.push(`<p class="md-h">${inl(hd[1])}</p>`); i++; continue; }
    if (/^\s*\|.*\|\s*$/.test(ln) && /^\s*\|?\s*:?-{2,}/.test(lines[i + 1] || "")) {
      const cells = (s) => s.trim().replace(/^\||\|$/g, "").split("|").map((c) => c.trim());
      const head = cells(ln); i += 2;
      const rows = [];
      while (i < lines.length && /^\s*\|.*\|\s*$/.test(lines[i])) rows.push(cells(lines[i++]));
      out.push(`<div class="md-t"><table class="t"><thead><tr>${head.map((c) => `<th>${inl(c)}</th>`).join("")}</tr></thead><tbody>${rows.map((r) => `<tr>${r.map((c) => `<td>${inl(c)}</td>`).join("")}</tr>`).join("")}</tbody></table></div>`);
      continue;
    }
    const li = /^\s*([-*•]|\d+[.)])\s+(.*)$/.exec(ln);
    if (li) {
      const ordered = /\d/.test(li[1]), items = [];
      while (i < lines.length) {
        const m = /^\s*([-*•]|\d+[.)])\s+(.*)$/.exec(lines[i]);
        if (m && /\d/.test(m[1]) === ordered) { items.push(m[2]); i++; }
        else if (lines[i].trim() && /^\s{2,}/.test(lines[i]) && items.length) { items[items.length - 1] += " " + lines[i].trim(); i++; }
        else break;
      }
      out.push(`<${ordered ? "ol" : "ul"}>${items.map((x) => `<li>${inl(x)}</li>`).join("")}</${ordered ? "ol" : "ul"}>`);
      continue;
    }
    const para = [];
    while (i < lines.length && lines[i].trim() && !/^\s*([-*•]|\d+[.)])\s+|^\s*```|^\s*#{1,6}\s/.test(lines[i]) && !/^\s*\|.*\|\s*$/.test(lines[i])) para.push(lines[i++]);
    if (para.length) out.push(`<p>${inl(para.join(" "))}</p>`); else i++;
  }
  return `<div class="md">${out.join("")}</div>`;
}
/* a citation clicked: its event in the open power cycle's lists, scrolled to, lit and opened; one the lists do not show (a search is on)
   among the events around it. From the AI panel the power cycle is opened first */
function aiGoCite(el, cycle) {
  const ids = (el.dataset.idx || "").split(",").filter(Boolean);
  if ($("#aiBody")) {
    if (!cycle || !S.c?.items.some((x) => x.id === cycle)) return toast(el.title || el.textContent);
    openDetail(cycle);
    return void decLoad().catch(() => { /* its card says why */ }).then(() => setTimeout(() => aiGoCite(el), 60));      // the card above is filled by then
  }
  const rows = ids.map((i) => $(`#drawer .dr-b .wrow[data-idx="${i}"]`) || $(`#drawer .dr-b .ctx[data-idx="${i}"]`)?.closest(".evi")).filter(Boolean);
  if (!rows.length) return ids.length ? loadRaw(ids[0], true) : toast(el.title || el.textContent);
  rows.forEach((r) => { r.classList.remove("flash"); void r.offsetWidth; r.classList.add("flash"); });
  const first = rows[0], data = first.matches(".wrow") && first.nextElementSibling;
  if (data && data.hidden) first.click();
  first.scrollIntoView({ behavior: "smooth", block: "center" });
}

/* ------------------------------------------------------------------ the power cycle picker: Chat (one), Summary (many) */
/* P: {key, items: [{id, type, time, subtype, extra}], multi, q (what is typed), f (the chip: all or a kind),
   sel (a Set when multi, else an id)}. Typing an ID or its number puts that one first
   and the nearest numbers after it; anything else (a date, a word) narrows the list. */
const CP_KINDS = [["hard", "Hard"], ["restart", "Restart"], ["shutdown", "Shutdown"], ["sleep", "Sleep"], ["unknown", "Undetermined"]];
const CP_MAX = 300;   // rows drawn at once: typing finds the rest
function cpMatch(items, raw) {
  const q = (raw || "").trim().toLowerCase();
  if (!q) return items;
  const m = /^([ts]?)\s*(\d+)$/.exec(q);
  if (m) {
    const n = +m[2], p = m[1].toUpperCase();
    return items.filter((x) => !p || x.id[0] === p).map((x) => [x, Math.abs(+x.id.slice(1) - n)]).sort((a, b) => a[1] - b[1]).map(([x]) => x);
  }
  return items.filter((x) => `${x.id} ${TYPES[x.type]?.label || ""} ${x.subtype || ""} ${fmt(x.time, false)}`.toLowerCase().includes(q));
}
const cpShown = (P) => cpMatch(P.items.filter((x) => P.f === "all" || x.type === P.f), P.q);
function cpChips(P) {
  const n = (f) => P.items.filter((x) => x.type === f).length;
  return [["all", "All", P.items.length], ...CP_KINDS.map(([k, l]) => [k, l, n(k)])]
    .filter(([k, , c]) => k === "all" || c)
    .map(([k, l, c]) => `<button class="fchip ${P.f === k ? "on" : ""}" data-cpf="${k}">${l}<span class="badge">${c}</span></button>`).join("");
}
function cpRows(P) {
  const rows = cpShown(P);
  if (!rows.length) return `<div class="muted small cp-none">No power cycle matches${P.q ? ` “${esc(P.q)}”` : ""}.</div>`;
  return rows.slice(0, CP_MAX).map((x) => {
    const on = P.multi ? P.sel.has(x.id) : P.sel === x.id;
    return `<div class="cp-it ${on ? "on" : ""}" data-id="${esc(x.id)}">${P.multi ? `<i class="cp-box">${on ? ICON.check : ""}</i>` : ""}<b class="mono">${esc(x.id)}</b>${chip(x.type)}
      <span class="cp-t" title="${esc(fmt(x.time))}">${fmt(x.time, false).slice(5)}</span><span class="cp-sub" title="${esc(x.subtype || "")}">${esc(x.subtype || "")}</span>${x.extra || ""}</div>`;
  }).join("") + (rows.length > CP_MAX ? `<div class="muted small cp-none">${(rows.length - CP_MAX).toLocaleString()} more: type an ID to find it</div>` : "");
}
function cpFoot(P) {
  const n = cpShown(P).length;
  return `${P.sel.size ? `<b>${P.sel.size} ticked</b><button class="lnk" data-cp-clear>Clear</button>` : '<span class="muted">Nothing ticked: the ones shown are used</span>'}
    <span class="spacer"></span>${n && n !== P.sel.size ? `<button class="lnk" data-cp-all>Tick all ${n} shown</button>` : ""}`;
}
function cpHtml(P) {
  return `<div class="cp" data-cp="${P.key}"><input type="search" class="cp-q" placeholder="Type a power cycle: T5, 5, a date or a word" value="${esc(P.q)}" autocomplete="off" spellcheck="false">
    <div class="cp-f">${cpChips(P)}</div><div class="cp-list scrl">${cpRows(P)}</div>${P.multi ? `<div class="cp-foot">${cpFoot(P)}</div>` : ""}</div>`;
}
/* onChange(P, "view" | "pick", id): the list was narrowed, or a power cycle chosen (or ticked) */
function cpWire(root, P, onChange) {
  const el = root.querySelector(`[data-cp="${P.key}"]`); if (!el) return;
  const q = el.querySelector(".cp-q");
  const redraw = () => {
    el.querySelector(".cp-list").innerHTML = cpRows(P);
    el.querySelector(".cp-f").innerHTML = cpChips(P);
    if (P.multi) el.querySelector(".cp-foot").innerHTML = cpFoot(P);
  };
  const pick = (id) => {
    if (P.multi) { if (P.sel.has(id)) P.sel.delete(id); else P.sel.add(id); redraw(); } else P.sel = id;
    onChange(P, "pick", id);
  };
  q.oninput = debounce(() => { P.q = q.value; redraw(); onChange(P, "view"); }, 120);
  q.onkeydown = (e) => { if (e.key === "Enter") { e.preventDefault(); const first = cpShown(P)[0]; if (first) pick(first.id); } };
  el.onclick = (e) => {
    const f = e.target.closest("[data-cpf]"); if (f) { P.f = f.dataset.cpf; redraw(); return onChange(P, "view"); }
    if (e.target.closest("[data-cp-all]")) { cpShown(P).forEach((x) => P.sel.add(x.id)); redraw(); return onChange(P, "pick"); }
    if (e.target.closest("[data-cp-clear]")) { P.sel.clear(); redraw(); return onChange(P, "pick"); }
    const it = e.target.closest(".cp-it"); if (it) pick(it.dataset.id);
  };
}

/* ------------------------------------------------------------------ the panel */
async function openAI(o = {}) {
  if (o.view) AI.view = o.view;
  if (o.cycle) { AI.about = "cycle"; AI.cycle = o.cycle; AI.view = o.view || "chat"; }
  openDrawer(`<div class="dr-h"><div style="flex:1;min-width:0">
      <div class="row" style="gap:6px"><span class="chip ai">${ICON.ai}AI</span><span class="muted small" id="aiRoad"></span></div>
      <h2>AI assistant</h2><div class="muted small">CodeMate, through the proxy on ${Auth.team() ? "the PC that runs LENS" : "this PC"} · LENS sends nothing anywhere else</div></div>
      <button class="icon-btn dr-close" aria-label="Close">${ICON.x}</button></div>
    <div class="ai-tabs" id="aiTabs"></div>
    <div class="dr-b" id="aiBody"><div class="loading"><div class="spin"></div></div></div>`);
  S.selected = null; $$("#cyc tr.sel").forEach((r) => r.classList.remove("sel"));
  await aiStatus();
  if (!AI.view) AI.view = !AI.st?.ready ? "conn" : S.c ? "summary" : "chat";
  drawAI();
  if (AI.view === "learn") decRefresh();
}
async function aiStatus() {
  AI.at = Date.now();
  try { AI.st = await api("/api/ai"); } catch (e) { AI.st = { error: e.message }; }
  aiDot();
  return AI.st;
}
function drawAI() {
  const b = $("#aiBody"); if (!b) return;
  const st = AI.st || {};
  $("#aiRoad").textContent = st.uses === "cli" ? "OpenCode program" : "CodeMate proxy";
  const tabs = [["summary", "Summary"], ["chat", "Chat"], ["learn", "Learning"], ["conn", "Connection"]];
  $("#aiTabs").innerHTML = `<div class="seg">${tabs.map(([k, l]) => `<button data-v="${k}" class="${AI.view === k ? "on" : ""}">${l}${k === "conn" ? `<i class="ai-dot ${aiDotCls()}"></i>` : ""}</button>`).join("")}</div>`;
  $$("#aiTabs button").forEach((x) => (x.onclick = () => { AI.view = x.dataset.v; drawAI(); if (AI.view === "learn") decRefresh(); }));   // (Learning: as it stands now)
  if (AI.view === "conn") { b.innerHTML = aiConnHtml(); aiWireConn(); }
  else if (AI.view === "learn") { b.innerHTML = aiLearnHtml(); aiWireLearn(); if (!AI.lib) aiLoadLearn(); }
  else if (AI.view === "summary" && typeof decSummaryHtml === "function") { b.innerHTML = decSummaryHtml(); decWireSummary(); }
  else { AI.view = "chat"; b.innerHTML = aiAskHtml(); aiWireAsk(); }
}
const aiDotCls = () => { const st = AI.st || {}, p = st.proxy || {}; return st.ready ? "ok" : (st.uses === "cli" ? st.program?.path : p.up) ? "warn" : "off"; };
function aiDot() {
  const btn = $("#aiBtn"); if (!btn) return;
  btn.classList.remove("dot-ok", "dot-warn", "dot-off"); btn.classList.add(`dot-${aiDotCls()}`);
  const st = AI.st || {};
  btn.title = st.ready ? "AI assistant · ready" : `AI assistant · ${st.why || st.error || "not connected"}`;
}

/* ------------------------------------------------------------------ Ask LENS */
const aiChatKey = () => `${AI.about === "none" || !S.c ? "-" : S.c.id}|${AI.about === "cycle" ? AI.cycle : ""}|${AI.audience}`;
const aiTurns = () => (AI.chats[aiChatKey()] = AI.chats[aiChatKey()] || []);
function aiAskHtml() {
  const st = AI.st || {}, c = S.c;
  if (!c && AI.about !== "none") AI.about = "none";
  const items = c ? c.items : [];
  if (AI.about === "cycle" && !items.some((x) => x.id === AI.cycle)) AI.cycle = (items.find((x) => x.type === "hard") || items[0])?.id || "";
  const turns = aiTurns(), caseData = AI.about !== "none";
  const sugg = !caseData ? ["What does Kernel-Power event 41 mean?", "How can a log tell a hard shutdown from a normal one?", "What is a Storport reset (event 129)?"]
    : AI.about === "cycle" ? [`Why did ${AI.cycle} happen?`, `Was the drive involved in ${AI.cycle}?`, `Explain ${AI.cycle} for a customer`]
      : ["Why did the hard shutdowns happen?", `Did the ${HV()} drive cause any shutdown?`, "Which errors in this case matter, and what do they mean?", "Write a short note for the customer"];
  const cur = items.find((x) => x.id === AI.cycle);
  const about = AI.about === "none" ? "No case data" : AI.about === "cycle" && cur ? `${cur.id} · ${TYPES[cur.type].label}` : "This case";
  return `<div class="chat-ctx">
      <div class="menu cp-menu ${AI.aboutOpen ? "open" : ""}" id="aiAboutM"><button class="btn small cp-btn" id="aiAboutB" title="What the chat is about">About: <b>${esc(about)}</b> ▾</button>
        <div class="menu-pop cp-pop" id="aiAboutP">${c ? `<a data-about="case" class="${AI.about === "case" ? "on" : ""}">This case<small>its verdicts and power cycles</small></a>` : ""}
          <a data-about="none" class="${AI.about === "none" ? "on" : ""}">No case data<small>only what you type</small></a>
          ${c ? `<div class="cp-h">Or one power cycle</div>${cpHtml(aiChatPicker())}` : ""}</div></div>
      <span class="spacer"></span>
      <div class="seg mini" id="aiAud" title="Who the answer is for">${[["technical", "Engineer"], ["simple", "Simple"]].map(([k, l]) => `<button data-a="${k}" class="${AI.audience === k ? "on" : ""}">${l}</button>`).join("")}</div>
    </div>
    ${caseData && !st.ready ? `<div class="ai-gate">${ICON.info}<span>${esc(st.why || "Run the connection test first")}. Case data is sent only after the test shows the AI cannot use tools. <a data-go="conn">Connection ›</a></span></div>` : ""}
    <div class="chat" id="aiChat">${turns.length ? turns.map(aiTurnHtml).join("") : `<div class="chat-empty">
        <div class="chat-hi">${ICON.ai}<div><b>Ask anything about ${caseData ? (AI.about === "cycle" ? esc(AI.cycle) : "this case") : "Windows event logs"}</b>
          <div class="muted small">${caseData ? "Power cycles, an error, an event ID, the SSD, memory: CodeMate answers from the case's logs (sent masked) and from what it knows, and says which is which. Click a citation to see its event." : "Any error, event ID, driver, SSD or memory question. Only what you type is sent."}</div></div></div>
        <div class="sugg">${sugg.map((x) => `<button class="fchip" data-q="${esc(x)}">${esc(x)}</button>`).join("")}</div></div>`}
      ${AI.busy?.task === "chat" ? aiWaitHtml() : ""}</div>
    <div class="chat-in"><textarea id="aiText" rows="2" placeholder="Ask about ${AI.about === "cycle" ? esc(AI.cycle) : caseData ? "this case" : "event logs"}…" aria-label="Your question" title="Enter sends, Shift+Enter starts a new line">${esc(AI.text)}</textarea>
      <div class="col"><button class="btn primary" id="aiSend" ${aiAnyBusy() ? "disabled" : ""}>${ICON.ai} Ask</button>
        ${turns.length ? '<button class="btn ghost small" id="aiClear" title="Start a new conversation">New chat</button>' : ""}</div></div>
    ${!st.log ? "" : Auth.team() ? '<div class="muted small ai-foot">Every question and answer is logged on the PC that runs LENS, with who asked. This chat is yours: colleagues do not see it.</div>' : `<div class="muted small ai-foot">Every question and answer is logged on this PC: <span class="mono">${esc(st.log)}</span></div>`}`;
}
/* the chat's power cycle picker: one, any kind (sleeps too), kept while the case is open */
function aiChatPicker() {
  if (AI.cp?.case !== S.c.id) AI.cp = { case: S.c.id, key: "chat", multi: false, q: "", f: "all", sel: null };
  AI.cp.items = S.c.items.map((x) => ({ id: x.id, type: x.type, time: startOf(x), subtype: x.subtype }));
  AI.cp.sel = AI.about === "cycle" ? AI.cycle : null;
  return AI.cp;
}
function aiTurnHtml(t) {
  if (t.role === "user") return `<div class="msg me"><div class="bubble">${esc(t.content)}</div></div>`;
  if (t.error) return `<div class="msg ai"><span class="av">${ICON.ai}</span><div class="err" style="display:block">${esc(t.error)}</div></div>`;
  const bad = Object.values(t.refs || {}).filter((r) => !r.ok).length;
  return `<div class="msg ai"><span class="av">${ICON.ai}</span><div class="msg-b">${aiMd(t.content, t.refs, t.masked)}
    ${bad ? `<div class="flagbox warn">${ICON.warn}<span>${bad} citation${bad > 1 ? "s" : ""} in red point at nothing LENS sent: don't rely on ${bad > 1 ? "them" : "it"}.</span></div>` : ""}
    <div class="msg-meta">${[t.seconds != null && `${t.seconds} s`, t.model].filter(Boolean).map(esc).join(" · ")}<button class="lnk" data-copy="${esc(t.content)}">Copy</button></div></div></div>`;
}
function aiWaitHtml() {
  return `<div class="msg ai wait"><span class="av">${ICON.ai}</span><div class="dots"><i></i><i></i><i></i></div>
    <span class="muted small ai-place"></span><span class="muted small" id="aiClock">${fmtDur((Date.now() - AI.busy.t0) / 1000)}</span><button class="btn ghost small" id="aiStop">Cancel</button></div>`;
}
function aiWireAsk() {
  const b = $("#aiBody");
  const menu = $("#aiAboutM"), pop = $("#aiAboutP");
  const shut = () => { AI.aboutOpen = false; menu?.classList.remove("open"); };
  $("#aiAboutB").onclick = (e) => {   // opened, it stays open while used; a click elsewhere closes it
    e.stopPropagation();
    AI.aboutOpen = !menu.classList.contains("open"); menu.classList.toggle("open", AI.aboutOpen);
    if (AI.aboutOpen) { pop.querySelector(".cp-q")?.focus(); document.addEventListener("click", shut, { once: true }); }
  };
  pop.onclick = (e) => {
    e.stopPropagation();
    const a = e.target.closest("[data-about]"); if (a) { AI.about = a.dataset.about; shut(); drawAI(); }
  };
  if (S.c) cpWire(pop, AI.cp, (P, why, id) => { if (why === "pick") { AI.about = "cycle"; AI.cycle = id; shut(); drawAI(); } });
  $$("#aiAud button").forEach((x) => (x.onclick = () => { AI.audience = x.dataset.a; drawAI(); }));
  const ta = $("#aiText");
  ta.oninput = () => (AI.text = ta.value);
  ta.onkeydown = (e) => {   // Enter asks, Shift+Enter starts a new line; an Enter that ends a Korean or Japanese word being typed does neither
    if (e.key !== "Enter" || e.shiftKey || e.isComposing || e.keyCode === 229) return;
    e.preventDefault(); aiSend();
  };
  $("#aiSend").onclick = () => aiSend();
  $("#aiClear")?.addEventListener("click", () => { AI.chats[aiChatKey()] = []; drawAI(); });
  b.onclick = (e) => {
    const q = e.target.closest("[data-q]"); if (q) return aiSend(q.dataset.q);
    if (e.target.closest("#aiStop")) return aiCancel();
    if (e.target.closest("[data-go]")) { AI.view = e.target.closest("[data-go]").dataset.go; return drawAI(); }
    const cp = e.target.closest("[data-copy]"); if (cp) return aiCopy(cp.dataset.copy, "Answer copied");
    const ci = e.target.closest(".cite[data-tag]"); if (ci) return aiGoCite(ci, AI.about === "cycle" ? AI.cycle : null);
    const a = e.target.closest("a.cyc"); if (a) return openDetail(a.dataset.id);
  };
  const ch = $("#aiChat"); ch.scrollTop = ch.scrollHeight;
  ta.focus({ preventScroll: true }); ta.setSelectionRange(ta.value.length, ta.value.length);   // ready to type, also after an answer
}
async function aiSend(q) {
  const text = (q ?? AI.text).trim();
  if (!text) return toast("Type a question first");
  if (aiAnyBusy()) return toast("The AI is still answering");
  const key = aiChatKey(), turns = aiTurns(), about = AI.about;
  turns.push({ role: "user", content: text });
  if (q == null) AI.text = "";
  const body = { job: aiJob(), audience: AI.audience, turns: turns.filter((t) => !t.error).map(({ role, content }) => ({ role, content })) };
  if (about !== "none" && S.c) { body.case = S.c.id; if (about === "cycle") body.cycle = AI.cycle; }
  if (body.cycle && CMP.case === S.c.id && CMP.fail === body.cycle && CMP.pass) body.beside = CMP.pass;   // the pair on the Compare tab
  AI.busy = { task: "chat", job: body.job, t0: Date.now() };
  if (aiOpen()) drawAI();
  $("#aiSaid").textContent = "Waiting for the AI";
  const tick = setInterval(() => { const c = $("#aiClock"); if (c && AI.busy) c.textContent = fmtDur((Date.now() - AI.busy.t0) / 1000); }, 500);
  try {
    const r = await api("/api/ai/chat", { method: "POST", body: JSON.stringify(body) });
    (AI.chats[key] = AI.chats[key] || []).push(r.ok ? { role: "assistant", content: r.answer, refs: r.refs, masked: r.masked, seconds: r.seconds, model: r.model }
      : { role: "assistant", content: "", error: r.error || "No answer" });
  } catch (e) {
    (AI.chats[key] = AI.chats[key] || []).push({ role: "assistant", content: "", error: e.data?.cancelled ? "Stopped" : e.message });
  } finally { clearInterval(tick); AI.busy = null; }
  aiLost(AI.chats[key].slice(-1)[0].error);
  if (aiOpen()) { drawAI(); $("#aiSaid").textContent = "The AI answered"; } else toast("The AI answered · open the AI panel to see it");
}
async function aiCancel() {
  const b = AI.busy || (typeof DEC !== "undefined" && DEC.busy); if (!b) return;
  try { await api(`/api/ai/cancel/${encodeURIComponent(b.job)}`, { method: "POST", body: "{}" }); } catch { /* it finished */ }
}

/* ------------------------------------------------------------------ Learning: the model, engineers' answers, learned types */
async function aiLoadLearn() {
  try { [AI.lib, AI.learned, AI.named] = await Promise.all(["library", "learned", "issues"].map((x) => api(`/api/ai/${x}`))); }
  catch { AI.lib = AI.lib || []; AI.learned = AI.learned || []; AI.named = AI.named || []; }
  if (aiOpen() && AI.view === "learn") drawAI();
}
function aiModelHtml(m, full = true) {
  const cur = m?.current;
  if (!cur) return `<div class="note">No model yet: it is trained the first time a case's AI decisions are opened.</div>`;
  const ck = cur.check;
  const check = !ck ? "" : ck.share ? `Checked on the rules' verdicts: ${aiPct(ck.new)} agreement (v${ck.old_v}: ${aiPct(ck.old)}).`
    : `Checked on ${ck.on}: it got ${ck.new} of ${ck.n} right (v${ck.old_v}: ${ck.old}).`;
  return `<div class="mdl">
      <div class="mdl-h"><span class="mdl-v">v${cur.v}</span><div><b>ML model in use</b><div class="muted small">trained ${aiWhen(cur.time)} · ${cur.silver} rule verdicts + ${cur.gold} engineers' answers · ${cur.features} inputs</div></div>
        <span class="spacer"></span>${teamAdmin() ? `<button class="btn small" data-train="1" ${aiAnyBusy() || AI.training ? "disabled" : ""}>${AI.training ? "Training…" : "Retrain"}${m.pending ? ` <span class="badge">${m.pending} new</span>` : ""}</button>` : ""}</div>
      <div class="mdl-stats"><div><b>${aiPct(cur.agree_rules)}</b><span>agrees with the rules</span></div>${cur.unseen ? `<div title="Each case was judged by a model trained without that case's answers. The rules alone: ${cur.unseen.rules} of ${cur.unseen.n}"><b>${cur.unseen.model}/${cur.unseen.n}</b><span>right on cases it had not seen (rules: ${cur.unseen.rules})</span></div>` : `<div><b>${cur.gold ? `${cur.gold_right}/${cur.gold}` : "—"}</b><span>engineers' answers it gets right</span></div>`}<div><b>${m.learned}</b><span>learned events that count</span></div></div>
      ${check ? `<div class="muted small">${esc(check)}</div>` : ""}
      ${full && m.versions?.length > 1 ? `<details class="ai-det"><summary>Versions · ${m.versions.length}</summary><ul class="vers">${m.versions.map((v) => `<li><b>v${v.v}</b><span class="chip ${v.status === "in use" ? "healthy" : v.status === "kept aside" ? "warning" : "nodata"}">${esc(v.status)}</span><span class="muted small">${esc(aiWhen(v.time))} · ${v.silver}+${v.gold} examples${v.check ? ` · ${v.check.share ? `${aiPct(v.check.new)} vs ${aiPct(v.check.old)}` : `${v.check.new}/${v.check.n} vs ${v.check.old}/${v.check.n}`}` : ""}</span>${v.status !== "in use" && teamAdmin() ? `<button class="lnk" data-use="${v.v}">Use this one</button>` : ""}</li>`).join("")}</ul></details>` : ""}
      <div class="muted small">An answer that corrects it retrains it at once${Auth.team() ? ", in the background" : ""}; ones that agree, after ${m.retrain_after}${m.pending ? ` (${m.pending} so far)` : ""}.${Auth.team() ? " One model for the whole team: everybody's answers train it, and everybody gets the new version." : ""}</div></div>`;
}
function aiLearnHtml() {
  const m = AI.st?.model, lib = AI.lib, lrn = AI.learned;
  return `${typeof decTypesSecHtml === "function" ? decTypesSecHtml() : ""}
    <div class="sec"><h4>The model</h4>${aiModelHtml(m)}
      <div class="muted small" style="margin-top:8px">A new version is used only if it gets no fewer of the engineers' answers right than the one before.${AI.st?.kept ? `<br>The model, the answers and the cases are in <span class="mono">${esc(AI.st.kept)}</span>. Updating LENS does not touch them.` : ""}</div></div>
    ${AI.named?.length ? `<div class="sec"><h4>Issues the team named · ${AI.named.length}</h4>
      <div class="scrl lib">${AI.named.map((e) => `<div class="lib-r"><span class="lib-t"><b>${esc(e.name)}</b>${e.ticket ? ` <span class="mono">${esc(e.ticket)}</span>` : ""}
        <div class="muted small">${esc([e.issue, e.seen && `before failures of ${e.seen.pcs} PC${e.seen.pcs > 1 ? "s" : ""}`, `${e.by || "an engineer"}, ${aiWhen(e.when)}`].filter(Boolean).join(" · "))}</div></span>${e.cause ? aiCauseChip(e.cause) : ""}<button class="lnk" data-unname="${esc(e.key)}">Remove</button></div>`).join("")}</div></div>` : ""}
    <div class="sec"><h4>Engineers' answers · ${lib ? lib.length : "…"}</h4>
      <div class="muted small" style="margin:-4px 0 8px">The model's training data, and the past cases the AI reviewer is shown.</div>
      ${!lib ? '<div class="loading"><div class="spin"></div></div>' : !lib.length ? '<div class="note">None yet. Open a power cycle: its AI card asks “Is this the cause?”</div>'
        : `<div class="scrl lib">${lib.map((e) => `<div class="lib-r"><b class="mono">${esc(e.cycle)}</b>${aiCauseChip(e.cause)}<span class="lib-t" title="${esc(e.desc || "")}">${esc(e.case_name)}${e.note ? ` · “${esc(e.note)}”` : ""}</span><span class="muted small">${esc(e.by || "engineer")} · ${esc(aiWhen(e.when))}</span></div>`).join("")}</div>`}</div>
    ${lrn?.length ? `<div class="sec"><details class="ai-det"><summary>All event types the AI learned · ${lrn.length}</summary><div class="scrl lib">${lrn.map((r) => aiLearnedRow(r)).join("")}</div></details></div>` : ""}`;
}
const aiSevCls = { info: "info", warning: "warning", error: "error", critical: "error" };
/* where a learned event type stands (lens/learning.py): [word, chip] */
const LRN = { active: ["Counts", "healthy"], trial: ["Watching", "info"], routine: ["Routine", "nodata"], noted: ["Name only", "nodata"],
  unsure: ["AI unsure", "nodata"], rejected: ["Rejected", "nodata"] };
const lrnChip = (r) => (r.ask ? '<span class="chip warning">Your call</span>' : `<span class="chip ${(LRN[r.status] || LRN.trial)[1]}">${(LRN[r.status] || LRN.trial)[0]}</span>`);
/* what an engineer can do with it: settle it either way, or hand it back to the logs */
function lrnActs(r) {
  const b = (status, text) => `<button class="lnk" data-learned="${esc(JSON.stringify({ provider: r.provider, eid: r.eid, status }))}">${text}</button>`;
  return r.backed === "engineer" ? b("auto", "Undo") : (r.status === "active" ? "" : b("active", "Count it")) + b("rejected", "Reject");
}
function aiLearnedRow(r) {
  return `<div class="lib-r ${r.status === "rejected" ? "off" : ""}"><b class="mono">${esc(r.eid)}</b><span class="lib-t"><b>${esc(r.title || "")}</b> <span class="muted small">${esc(String(r.provider).replace("Microsoft-Windows-", ""))}</span>
      <div class="muted small">${esc(r.why || "")}</div></span>${lrnChip(r)}<span class="acts">${lrnActs(r)}</span></div>`;
}
function aiWireLearn() {
  $("#aiBody").onclick = async (e) => {
    if (typeof decTypesClick === "function" && decTypesClick(e)) return;   // the case's new event types
    const t = e.target.closest("[data-train]"); if (t) return aiTrain();
    const u = e.target.closest("[data-use]");
    if (u) { try { const r = await api("/api/ai/model/use", { method: "POST", body: JSON.stringify({ v: +u.dataset.use }) }); AI.st.model = r.model; toast(`Model v${u.dataset.use} in use`); if (typeof decRefresh === "function") decRefresh(); } catch (er) { toast(er.message); } return drawAI(); }
    const l = e.target.closest("[data-learned]");
    if (l) { await aiSetLearned(JSON.parse(l.dataset.learned)); drawAI(); }
    const n = e.target.closest("[data-unname]");
    if (n) {
      const it = AI.named.find((x) => x.key === n.dataset.unname);
      try { AI.named = (await api("/api/ai/issues", { method: "POST", body: JSON.stringify({ key: it.key, name: null, by: aiUser(), seen: it.when }) })).issues; toast(`Removed: LENS shows it as “${it.issue}” again`); if (S.c) { decRefresh(); briefAgain(); } }
      catch (er) { toast(er.message); if (er.data?.named) aiLoadLearn(); }
      drawAI();
    }
  };
}
async function aiSetLearned(body) {
  try {
    const r = await api("/api/ai/learned", { method: "POST", body: JSON.stringify({ ...body, by: aiUser() }) });
    AI.learned = r.learned; if (AI.st) AI.st.model = r.model;
    toast(body.status === "active" ? "It counts from the next analysis on" : body.status === "rejected" ? "Rejected: it never counts" : "Left to the logs again");
    if (typeof decRefresh === "function") decRefresh();
  } catch (e) { toast(e.message); }
}
async function aiTrain() {
  if (AI.training) return;
  AI.training = true; if (aiOpen()) drawAI();
  try {
    const r = await api("/api/ai/model/train", { method: "POST", body: JSON.stringify({ reason: "retrained by " + (aiUser() || "an engineer") }) });
    if (AI.st) AI.st.model = r.model;
    toast(r.training ? "The model trains in the background: everybody gets the new version when it has passed" : r.promoted ? `Model v${r.entry.v} promoted` : `v${r.entry.v} did worse: kept aside, v${r.model.current?.v} stays in use`);
    if (typeof decRefresh === "function") decRefresh();
  } catch (e) { toast(e.message); }
  finally { AI.training = false; }
  if (aiOpen()) drawAI();
}

/* ------------------------------------------------------------------ Connection */
function aiConnHtml() {
  const st = AI.st || {}, s = st.settings || {}, p = st.proxy || {}, testing = AI.busy?.task === "test", cli = st.uses === "cli";
  let cls, label, line;
  if (testing) [cls, label, line] = ["restart", "Testing…", "Step by step - a minute or two"];
  else if (st.error) [cls, label, line] = ["error", "Error", st.error];
  else if (cli) {
    const v = st.verified, prog = st.program || {};
    [cls, label] = !prog.path ? ["error", "Not found"] : st.ready ? ["healthy", "Ready"] : v && !v.lock ? ["error", "Not locked"] : ["warning", "Not tested"];
    line = !prog.path ? prog.how : st.ready ? `OpenCode ${v.version || ""} · ${s.model || "OpenCode's default model"} · tested ${aiWhen(v.time)}` : `${prog.path} · ${prog.how}`;
  } else if (!p.folder) [cls, label, line] = ["error", "Not found", p.how];
  else if (!p.up) [cls, label, line] = ["nodata", "Stopped", `${p.error}${p.running ? " - its run.json says it runs: press Stop, then Start" : ""}`];
  else if (p.auth === false) [cls, label, line] = ["error", "Key refused", "The proxy refused LENS's key: check ShimKey in its settings.json"];
  else if (st.ready) [cls, label, line] = ["healthy", "Ready", `127.0.0.1:${p.port} · model ${p.model} · tested ${aiWhen(p.verified?.time)}`];
  else if (p.verified && !p.verified.lock) [cls, label, line] = ["error", "Not locked", "The last test could not show that the proxy's tools are locked"];
  else [cls, label, line] = ["warning", "Not tested", `Running on 127.0.0.1:${p.port} · model ${p.model} · ${st.why || "run the test"}`];
  const steps = AI.steps || [];
  const f = AI.form || { backend: s.backend || "proxy", proxy_folder: s.proxy_folder || "", proxy_port: s.proxy_port || "", program: s.program || "", model: s.model || "", timeout_s: s.timeout_s ?? 180, mask: s.mask !== false };
  const models = [...new Set([...(st.models || []), f.model].filter(Boolean))];
  const open = AI.setOpen ?? (!cli && !p.folder);
  if (!teamAdmin()) return `<div class="sec"><div class="conn ${cls}"><span class="chip ${cls}">${label}</span><div class="conn-t"><b>${cli ? "OpenCode program" : "CodeMate proxy"}</b><div class="muted small">${st.ready ? "Ready: ask away." : `${esc(st.why || line)}. An admin of this LENS connects it (your initials, top right · Team).`}</div></div></div></div>`;
  return `<div class="sec"><div class="conn ${cls}"><span class="chip ${cls}">${label}</span><div class="conn-t"><b>${cli ? "OpenCode program" : "CodeMate proxy"}</b><div class="muted small">${esc(line)}</div></div></div>
      <div class="row conn-b">${cli ? "" : `<button class="btn" id="aiStart" ${p.up || !p.can_start || AI.starting ? "disabled" : ""} title="${esc(p.can_start ? "start.ps1, in a hidden window" : p.start_why || "")}">${AI.starting === "start" ? '<span class="spin ai-sp"></span> Starting…' : `${ICON.play} Start`}</button>
        <button class="btn" id="aiStopPx" ${!p.up || !p.can_start || AI.starting ? "disabled" : ""} title="stop.ps1: ends the proxy and its OpenCode">${AI.starting === "stop" ? "Stopping…" : "Stop"}</button>`}
        <span class="spacer"></span><button class="btn ${testing ? "" : "primary"}" id="aiTest" ${AI.busy && !testing ? "disabled" : ""}>${testing ? "Cancel" : "Test connection"}</button></div>
      ${steps.length || testing ? `<ul class="ai-steps" id="aiSteps">${aiStepsHtml()}</ul>` : ""}
      ${steps.length && !testing ? '<div class="row ai-rep"><span class="spacer"></span><button class="btn ghost small" id="aiCopy" title="The checklist as text, to paste into a message">Copy report</button></div>' : ""}
      <div class="muted small" style="margin-top:10px">The test asks the AI to read a file LENS puts in the proxy's empty work folder: case data is sent only if it cannot.</div></div>
    <div class="sec"><details class="ai-set" id="aiSet" ${open ? "open" : ""}><summary>Settings</summary>
      <div class="ai-form">
        <label class="ai-f"><span>Connection</span><select id="aiBackend"><option value="proxy">CodeMate proxy (recommended)</option><option value="auto">Auto: the proxy when it runs, else the program</option><option value="cli">OpenCode program</option></select></label>
        ${f.backend !== "cli" ? `<label class="ai-f"><span>Proxy folder</span><input type="text" id="aiFolder" value="${esc(f.proxy_folder)}" placeholder="${esc(p.folder && !s.proxy_folder ? p.folder : "…\\proxy\\opencode-openai-shim")}" spellcheck="false" autocomplete="off"></label>
        <div class="muted small ai-hint">The folder with <span class="mono">shim.mjs</span>. Empty: LENS looks next to its own folder.</div>
        <label class="ai-f"><span>Port</span><span><input type="number" id="aiPort" min="1" max="65535" value="${esc(f.proxy_port)}" placeholder="${esc(p.port || 8000)}"> <span class="muted">empty: the proxy's ShimPort</span></span></label>
        <div class="ai-f"><span>Key</span><span class="muted">${esc(p.key || "—")}</span></div>` : ""}
        ${f.backend !== "proxy" ? `<label class="ai-f"><span>OpenCode program</span><input type="text" id="aiProg" value="${esc(f.program)}" placeholder="${esc(st.program?.path && !s.program ? st.program.path : "opencode")}" spellcheck="false" autocomplete="off"></label>
        <label class="ai-f"><span>Model</span><select id="aiModel"><option value="">OpenCode's default</option>${models.map((m) => `<option value="${esc(m)}" ${m === f.model ? "selected" : ""}>${esc(m)}</option>`).join("")}</select></label>` : ""}
        <label class="ai-f"><span>Time limit</span><span><input type="number" id="aiTime" min="20" max="900" value="${esc(f.timeout_s)}"> seconds</span></label>
        <label class="ai-chk"><input type="checkbox" id="aiMask" ${f.mask ? "checked" : ""}> Mask the PC's name, people's accounts and drive serial numbers before sending</label>
        <div class="row"><span class="muted small" id="aiSetMsg"></span><span class="spacer"></span><button class="btn" id="aiSave" ${AI.busy ? "disabled" : ""}>Save</button></div>
      </div></details></div>
    ${st.log ? `<div class="muted small ai-foot">Settings: <span class="mono">${esc(st.file || "")}</span><br>Every question and answer is logged on this PC: <span class="mono">${esc(st.log)}</span></div>` : ""}`;
}
function aiStepsHtml() {
  const mark = (ok) => (ok === true ? ICON.check : ok === false ? ICON.x : "–");
  const rows = (AI.steps || []).map((x) => `<li class="${x.ok === true ? "ok" : x.ok === false ? "bad" : "unk"}"><i>${mark(x.ok)}</i><b>${esc(x.label)}</b><span>${esc(x.detail)}</span></li>`);
  if (AI.busy?.task === "test") rows.push(`<li class="run"><i><span class="spin ai-sp"></span></i><b>Working…</b><span id="aiClock">${fmtDur((Date.now() - AI.busy.t0) / 1000)}</span></li>`);
  return rows.join("");
}
function aiWireConn() {
  if (!teamAdmin()) return;      // a line that says how it stands, and nothing to press
  $("#aiBackend").value = (AI.form || AI.st?.settings || {}).backend || "proxy";
  $("#aiBackend").onchange = () => { aiForm(); drawAI(); };
  $("#aiTest").onclick = aiTest;
  $("#aiCopy")?.addEventListener("click", () => aiCopy(AI.report || aiReportText(), "Report copied"));
  $("#aiSave").onclick = aiSave;
  $("#aiSet").ontoggle = (e) => (AI.setOpen = e.target.open);
  ["aiFolder", "aiPort", "aiProg", "aiModel", "aiTime"].forEach((id) => $("#" + id)?.addEventListener("input", aiForm));
  $("#aiMask").onchange = aiForm;
  $("#aiStart")?.addEventListener("click", () => aiProxy("start"));
  $("#aiStopPx")?.addEventListener("click", () => aiProxy("stop"));
}
function aiForm() {
  const v = (id) => $("#" + id)?.value;
  const old = AI.form || { ...(AI.st?.settings || {}) };
  AI.form = { ...old, backend: v("aiBackend") ?? old.backend, proxy_folder: v("aiFolder") ?? old.proxy_folder, proxy_port: v("aiPort") ?? old.proxy_port,
    program: v("aiProg") ?? old.program, model: v("aiModel") ?? old.model, timeout_s: v("aiTime") ?? old.timeout_s, mask: $("#aiMask") ? $("#aiMask").checked : old.mask };
}
async function aiSave() {
  aiForm();
  const f = AI.form, msg = $("#aiSetMsg");
  try {
    AI.st = { ...(await api("/api/ai/settings", { method: "POST", body: JSON.stringify({ backend: f.backend, proxy_folder: (f.proxy_folder || "").trim(),
      proxy_port: +f.proxy_port || 0, program: (f.program || "").trim(), model: f.model || "", timeout_s: +f.timeout_s, mask: !!f.mask }) })), model: AI.st?.model, kept: AI.st?.kept };
    AI.form = null; aiDot(); drawAI(); toast("AI settings saved");
  } catch (e) { msg.textContent = e.message; msg.style.color = "var(--bad)"; }
}
async function aiProxy(what) {
  AI.starting = what; drawAI();
  try { const r = await api(`/api/ai/proxy/${what}`, { method: "POST", body: "{}" }); AI.st = { ...r.status, model: AI.st?.model, kept: AI.st?.kept }; toast(r.message || (what === "start" ? "Proxy started" : "Proxy stopped")); }
  catch (e) { toast(e.message); await aiStatus(); }
  finally { AI.starting = false; }
  aiDot(); if (aiOpen()) drawAI();
}
async function aiTest() {
  if (aiAnyBusy()) return AI.busy?.task === "test" ? aiCancel() : toast("The AI is still answering");
  const job = aiJob();
  AI.busy = { task: "test", job, t0: Date.now() }; AI.steps = []; AI.report = "";
  drawAI();
  const poll = setInterval(async () => {
    try { const p = await api(`/api/ai/progress/${encodeURIComponent(job)}`); if (AI.busy?.job === job && p.steps?.length >= AI.steps.length) AI.steps = p.steps; } catch { /* finished meanwhile */ }
    const ul = $("#aiSteps"); if (ul && AI.busy?.job === job) ul.innerHTML = aiStepsHtml();
  }, 600);
  try {
    const r = await api("/api/ai/test", { method: "POST", body: JSON.stringify({ job }) });
    AI.steps = r.steps; AI.report = r.report;
  } catch (e) {
    AI.steps = [...(AI.steps || []), { key: "end", label: e.data?.cancelled ? "Stopped" : "Test failed", ok: e.data?.cancelled ? null : false, detail: e.data?.cancelled ? "" : e.message }];
  } finally { clearInterval(poll); AI.busy = null; }
  await aiStatus();
  if (aiOpen()) drawAI();
  if (typeof decRefresh === "function") decRefresh();
}
function aiReportText() {
  const mark = { true: "✓", false: "✗", null: "–" };
  return ["LENS AI connection test", ...(AI.steps || []).map((x) => `${mark[x.ok]} ${x.label}: ${x.detail}`)].join("\n");
}

$("#aiBtn")?.addEventListener("click", () => openAI());
/* the dot on the AI button. How the connection stands is not asked at regular intervals, but when it can matter: on coming back to the
   page, on opening the AI or a power cycle while it was away (aiCycleSec), after an answer that did not come. Only the Connection view,
   while it is open, follows it */
async function aiLook() {
  if (document.hidden || aiAnyBusy() || !Auth.user() || Date.now() - (AI.at || 0) < 5000) return;   // (first asked once signed in: app.js init)
  await aiStatus();
  if (aiOpen() && AI.view === "conn" && !AI.starting && !$("#aiBody").contains(document.activeElement)) drawAI();   // unless something in the panel is being typed into
}
window.addEventListener("focus", aiLook);
document.addEventListener("visibilitychange", aiLook);
setInterval(() => { if (aiOpen() && AI.view === "conn") aiLook(); }, 30000);
/* why: the error of an answer, if any. A moment later, for the server remembers for 4 s that the proxy was there */
function aiLost(why) { if (why && why !== "Stopped") setTimeout(aiLook, 5200); }
