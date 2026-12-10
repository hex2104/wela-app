/* LENS - the AI panel: OpenCode (CodeMate) on this PC, tested, then tried on the open case. Loaded after app.js.
   Its three tasks are the AI boxes of LENS's flow diagram at a first size: the LLM reviewer (one power cycle, from its own
   lists, citing their events), the event learner (what an event ID means) and the AI summary. Case data is sent only once
   the connection test has shown OpenCode's tools are locked (lens/ai.py). */
"use strict";

const AI = { st: null, steps: null, report: "", task: "review", cycle: null, ev: null, text: "", res: {}, busy: null,
  ids: null, idsFor: null, form: null, setOpen: null };
const AI_TASKS = [
  ["review", "Review a power cycle", "The LLM reviewer reads this power cycle's own lists and must cite their events. LENS checks every citation and sets the AI's verdict beside its rules'."],
  ["explain", "Explain an event ID", "The event learner: what an event ID means, its category and severity, beside what LENS knows of it."],
  ["summary", "Summarize the case", "The AI summary: the whole case in technical and in simple words."],
];
const AI_CAUSE = { drive: "The drive", software: "Software", user: "A person", power: "Power", unknown: "Can't tell" };
const AI_SEV = { info: "info", warning: "warning", error: "error", critical: "error" };
const aiJob = () => crypto.randomUUID?.() || `${Date.now().toString(36)}-${Math.random().toString(36).slice(2)}`;
const aiOpen = () => $("#drawer").classList.contains("open") && !!$("#aiBody");
const aiPct = (c) => (c == null ? "—" : `${Math.round(c * 100)}%`);

async function openAI(o = {}) {
  if (o.task) AI.task = o.task;
  if (o.cycle) AI.cycle = o.cycle;
  openDrawer(`<div class="dr-h"><div style="flex:1;min-width:0">
      <div class="row" style="gap:6px"><span class="chip ai">${ICON.ai}AI</span><span class="muted small">preview</span></div>
      <h2>AI assistant</h2><div class="muted small">CodeMate through OpenCode, run on this PC · LENS itself makes no network calls</div></div>
      <button class="icon-btn dr-close" aria-label="Close">${ICON.x}</button></div>
    <div class="dr-b" id="aiBody"><div class="loading"><div class="spin"></div></div></div>`);
  S.selected = null; $$("#cyc tr.sel").forEach((r) => r.classList.remove("sel"));
  try { AI.st = await api("/api/ai"); } catch (e) { AI.st = { error: e.message }; }
  if (S.c && AI.idsFor !== S.c.id) aiLoadIds();
  drawAI();
}
async function aiLoadIds() {
  const id = S.c.id;
  AI.idsFor = id; AI.ids = null;
  try {
    const rows = await api(`/api/cases/${encodeURIComponent(id)}/ids`);
    /* IDs LENS does not use yet first, then those with errors or warnings, then the most logged */
    rows.sort((a, b) => (!!a.u - !!b.u) || (b.er + b.wa) - (a.er + a.wa) || b.n - a.n);
    if (AI.idsFor === id) AI.ids = rows;
  } catch { if (AI.idsFor === id) AI.ids = []; }
  if (aiOpen()) drawAI();
}

/* ------------------------------------------------------------------ drawing */
function drawAI() {
  const b = $("#aiBody"); if (!b) return;
  const st = AI.st || {};
  b.innerHTML = `<div class="sec">${aiConnHtml()}</div>
    <div class="sec"><h4>Try it on this case</h4>${aiCaseHtml()}</div>
    <div class="sec"><h4>Ask anything</h4>
      <textarea id="aiText" rows="3" placeholder="e.g. What does Kernel-Power event 41 mean?">${esc(AI.text)}</textarea>
      <div class="row" style="margin-top:8px"><span class="muted small">Only what you type is sent.</span><span class="spacer"></span>
        <button class="btn" id="aiSend" ${AI.busy ? "disabled" : ""}>Send</button></div>
      <div class="ai-res" id="aiRes-ask">${aiResHtml("ask")}</div></div>
    ${st.log ? `<div class="muted small ai-foot">Every question and answer is logged on this PC, in <span class="mono">${esc(st.log)}</span></div>` : ""}`;
  aiWire();
}
function aiConnHtml() {
  const st = AI.st || {}, s = st.settings || {}, v = st.verified, prog = st.program || {}, testing = AI.busy?.task === "test";
  const [cls, label] = testing ? ["restart", "Testing…"] : st.error ? ["error", "Error"] : !prog.path ? ["error", "Not found"]
    : st.ready ? ["healthy", "Ready"] : v && !v.lock ? ["error", "Not locked"] : ["nodata", "Not tested"];
  const line = st.error ? st.error : !prog.path ? prog.how
    : st.ready ? `OpenCode ${v.version || ""} · ${s.model || "OpenCode's default model"} · tested ${aiWhen(v.time)}`
    : `${prog.path} · ${prog.how}`;
  const steps = AI.steps || [];
  const f = AI.form || { program: s.program || "", model: s.model || "", timeout_s: s.timeout_s ?? 180, mask: s.mask !== false };
  const models = [...new Set([...(st.models || []), f.model].filter(Boolean))];
  const open = AI.setOpen ?? (!prog.path && !st.error);
  return `<h4>Connection</h4>
    <div class="ai-status"><span class="chip ${cls}">${label}</span><span class="ai-line">${esc(line)}</span><span class="spacer"></span>
      <button class="btn ${testing ? "" : "primary"}" id="aiTest" ${AI.busy && !testing ? "disabled" : ""}>${testing ? "Cancel" : "Test connection"}</button></div>
    ${steps.length || testing ? `<ul class="ai-steps" id="aiSteps">${aiStepsHtml()}</ul>` : ""}
    ${steps.length && !testing ? `<div class="row ai-rep"><span class="spacer"></span><button class="btn ghost small" id="aiCopy" title="The checklist as text, to paste into a message">Copy report</button></div>` : ""}
    <details class="ai-set" id="aiSet" ${open ? "open" : ""}><summary>Settings</summary>
      <div class="ai-form">
        <label class="ai-f"><span>OpenCode program</span><input type="text" id="aiProg" value="${esc(f.program)}" placeholder="${esc(prog.path && !s.program ? prog.path : "opencode")}" spellcheck="false" autocomplete="off"></label>
        <div class="muted small ai-hint">Empty: LENS looks for <span class="mono">opencode</span> on the PATH. To find it, run <span class="mono">where opencode</span> in a terminal on this PC, or see the command in the CodeMate terminal profile's settings.</div>
        <label class="ai-f"><span>Model</span><select id="aiModel"><option value="">OpenCode's default</option>${models.map((m) => `<option value="${esc(m)}" ${m === f.model ? "selected" : ""}>${esc(m)}</option>`).join("")}</select></label>
        <label class="ai-f"><span>Time limit</span><span><input type="number" id="aiTime" min="20" max="900" value="${esc(f.timeout_s)}"> seconds</span></label>
        <label class="ai-chk"><input type="checkbox" id="aiMask" ${f.mask ? "checked" : ""}> Mask the PC's name, people's accounts and drive serial numbers before sending</label>
        <div class="row"><span class="muted small" id="aiSetMsg"></span><span class="spacer"></span><button class="btn" id="aiSave" ${AI.busy ? "disabled" : ""}>Save</button></div>
      </div></details>`;
}
function aiStepsHtml() {
  const mark = (ok) => (ok === true ? ICON.check : ok === false ? ICON.x : "–");
  const rows = (AI.steps || []).map((x) => `<li class="${x.ok === true ? "ok" : x.ok === false ? "bad" : "unk"}"><i>${mark(x.ok)}</i><b>${esc(x.label)}</b><span>${esc(x.detail)}</span></li>`);
  if (AI.busy?.task === "test") rows.push(`<li class="run"><i><span class="spin ai-sp"></span></i><b>Working…</b><span id="aiClock">${fmtDur((Date.now() - AI.busy.t0) / 1000)}</span></li>`);
  return rows.join("");
}
function aiCaseHtml() {
  if (!S.c) return `<div class="note">Open a case to try the AI on it. Start with the demo case (<b>Try demo data</b>): its logs are made up, so nothing real is sent.</div>`;
  const st = AI.st || {}, [, , what] = AI_TASKS.find(([k]) => k === AI.task);
  let pick = "";
  if (AI.task === "review") {
    if (!S.c.items.some((x) => x.id === AI.cycle)) AI.cycle = (S.c.items.find((x) => x.type === "hard") || S.c.items[0])?.id || null;
    pick = `<select id="aiCycle">${S.c.items.map((x) => `<option value="${esc(x.id)}" ${x.id === AI.cycle ? "selected" : ""}>${esc(`${x.id} · ${TYPES[x.type].short} · ${fmt(x.time, false)} · ${x.subtype}`)}</option>`).join("")}</select>`;
  } else if (AI.task === "explain") {
    const ids = AI.ids;
    if (ids && ids.length && !ids.some((x) => aiEvKey(x) === AI.ev)) AI.ev = aiEvKey(ids[0]);
    pick = !ids ? '<span class="muted small">Loading the case\'s event IDs…</span>' : !ids.length ? '<span class="muted small">No event IDs in this case.</span>'
      : `<select id="aiEv">${ids.map((x) => `<option value="${esc(aiEvKey(x))}" ${aiEvKey(x) === AI.ev ? "selected" : ""}>${esc(`${x.p.replace("Microsoft-Windows-", "")} ${x.e} · ${x.n.toLocaleString()}×${x.er ? ` · ${x.er} errors` : ""}${x.wa ? ` · ${x.wa} warnings` : ""}${x.u ? "" : " · not used by LENS"}`)}</option>`).join("")}</select>`;
  }
  const can = st.ready && !AI.busy && (AI.task !== "explain" || AI.ev);
  return `<div class="seg ai-seg" id="aiSeg">${AI_TASKS.map(([k, l]) => `<button data-t="${k}" class="${AI.task === k ? "on" : ""}">${l}</button>`).join("")}</div>
    <div class="muted small ai-what">${esc(what)}</div>
    <div class="row ai-pick">${pick.startsWith("<select") ? pick : `${pick}<span class="spacer"></span>`}<button class="btn primary" id="aiGo" ${can ? "" : "disabled"}>${ICON.ai} Ask AI</button></div>
    ${st.ready ? "" : `<div class="muted small ai-gate">${ICON.info}<span>${esc(st.why || "Run the connection test first")}. LENS sends case data only after the test shows OpenCode's tools are locked.</span></div>`}
    <div class="ai-res" id="aiRes-${AI.task}">${aiResHtml(AI.task)}</div>`;
}
const aiEvKey = (x) => `${x.k}|${x.p}|${x.e}`;
function aiWhen(iso) {
  const t = Date.parse(iso || ""); if (!t) return "";
  const m = Math.round((Date.now() - t) / 60000);
  return m < 1 ? "just now" : m < 60 ? `${m} min ago` : fmtTs(t / 1000, false);
}

/* ------------------------------------------------------------------ results */
function aiResHtml(task) {
  const b = AI.busy;
  if (b && b.task === task) return `<div class="ai-wait"><span class="spin ai-sp"></span><span>Waiting for the AI… <b id="aiClock">${fmtDur((Date.now() - b.t0) / 1000)}</b></span><span class="spacer"></span><button class="btn ghost small" id="aiStop">Cancel</button></div>`;
  const r = AI.res[task]; if (!r) return "";
  if (task !== "ask" && r.case !== S.c?.id) return "";   // asked of another case
  const x = r.checked;
  const body = r.errorOnly || (!r.ok && !r.answer) ? `<div class="err" style="display:block">${esc(r.error || "No answer")}</div>`
    : task === "review" && x ? aiReviewHtml(r, x) : task === "explain" && x ? aiExplainHtml(x) : task === "summary" && x ? aiSummaryHtml(x)
    : `<div class="ai-ans">${esc(r.answer)}</div>`;
  return `${task !== "ask" && r.label ? `<div class="ai-for muted small">${r.label}</div>` : ""}${body}${aiMetaHtml(r)}`;
}
function aiProblems(x) {
  return x.problems?.length ? `<div class="flagbox warn">${ICON.warn}<span>${esc(x.problems.join(" · "))}</span></div>` : "";
}
function aiReviewHtml(r, x) {
  if (!x.json) return aiProblems(x) + `<div class="ai-ans">${esc(r.answer)}</div>`;
  const L = x.lens, mark = (ok) => (ok === true ? `<i class="ai-ok">${ICON.check}</i>` : ok === false ? `<i class="ai-no">${ICON.x}</i>` : '<i class="ai-na">–</i>');
  const agree = x.decision === "agree";
  return `<div class="assess">
    <div class="ai-cmp"><span></span><b>Rules (LENS)</b><b>AI</b><span></span>
      <span>Kind</span><span>${chip(L.verdict)}</span><span>${chip(x.verdict)}</span>${mark(x.agree.verdict)}
      <span>Cause</span><span>${esc(AI_CAUSE[L.cause] || L.cause)}</span><span>${esc(AI_CAUSE[x.cause] || x.cause)}</span>${mark(x.agree.cause)}
      <span>Confidence</span><span>${aiPct(L.confidence)}</span><span>${aiPct(x.confidence)}</span><span></span></div>
    <div class="flagbox ${agree ? "ok" : "warn"}">${agree ? ICON.ok : ICON.warn}<span>${agree ? "They agree: the verdict stands." : `Needs review: ${esc(x.problems.join(" · "))}`}</span></div>
    ${x.reasons.length ? `<ul class="reasons">${x.reasons.map((rs) => `<li>${esc(rs.text)} ${rs.events.map((e) => `<span class="chip ${e.ok ? "other" : "error"} etag" title="${esc(e.ok ? e.line : "Not in this power cycle's lists")}">${esc(e.tag)}</span>`).join(" ")}</li>`).join("")}</ul>
      <div class="muted small" style="margin-top:6px">${x.found} of ${x.cited} cited event${x.cited === 1 ? " is" : "s are"} in this power cycle's lists · point at a tag to see the event.</div>` : ""}
    ${x.technical ? `<div class="ai-sum"><b>Technical</b><p>${esc(x.technical)}</p></div>` : ""}
    ${x.simple ? `<div class="ai-sum"><b>Simple</b><p>${esc(x.simple)}</p></div>` : ""}</div>`;
}
function aiExplainHtml(x) {
  const L = x.lens || {};
  const knows = L.title ? `“${esc(L.title)}”${L.use ? ` · ${esc(L.use)}` : " · not used in its rules"}` : "not in its reference yet";
  if (!x.json) return aiProblems(x);
  return `<div class="assess">
    ${x.meaning ? `<div class="ai-mean">${esc(x.meaning)}</div>` : ""}
    <div class="a-row"><span>Category</span><span class="chip other">${esc(x.category || "—")}</span></div>
    <div class="a-row"><span>Severity</span><span class="chip ${AI_SEV[x.severity] || "nodata"}">${esc(x.severity || "—")}</span></div>
    <div class="a-row"><span>About the drive?</span><span class="chip ${x.drive_related ? "samp" : "other"}">${x.drive_related ? "Yes" : "No"}</span></div>
    <div class="a-row"><span>AI confidence</span>${x.confidence == null ? "—" : confBar(x.confidence)}</div>
    ${x.use ? `<div class="muted small" style="margin-top:6px">How to use it: ${esc(x.use)}</div>` : ""}
    ${aiProblems(x)}</div>
    <div class="ai-lens"><b>LENS:</b> ${knows}</div>`;
}
function aiSummaryHtml(x) {
  return `<div class="assess ai-sums">${aiProblems(x)}${x.technical ? `<div class="ai-sum"><b>Technical</b><p>${esc(x.technical)}</p></div>` : ""}${x.simple ? `<div class="ai-sum"><b>Simple</b><p>${esc(x.simple)}</p></div>` : ""}</div>`;
}
function aiMetaHtml(r) {
  const bits = [r.seconds != null && `${r.seconds} s`, r.model, r.tokens && `${r.tokens.in.toLocaleString()} tokens in · ${r.tokens.out.toLocaleString()} out`].filter(Boolean);
  return `${bits.length ? `<div class="ai-meta muted small">${esc(bits.join(" · "))}</div>` : ""}
    ${r.masked?.length ? `<div class="ai-meta muted small">Masked before sending: ${r.masked.map(([t, v]) => `<span class="mono">${esc(t)}</span> ${esc(v)}`).join(" · ")}</div>` : ""}
    ${r.prompt ? `<details class="ai-det"><summary>What was sent · ${r.prompt.length.toLocaleString()} characters</summary><pre class="data">${esc(r.prompt)}</pre></details>` : ""}
    ${r.answer ? `<details class="ai-det"><summary>The answer as it came</summary><pre class="data">${esc(r.answer)}</pre></details>` : ""}`;
}

/* ------------------------------------------------------------------ actions */
function aiWire() {
  const b = $("#aiBody");
  $("#aiTest").onclick = aiTest;
  $("#aiCopy")?.addEventListener("click", () => aiCopy(AI.report || aiReportText()));
  $("#aiSave").onclick = aiSave;
  $("#aiSet").ontoggle = (e) => (AI.setOpen = e.target.open);
  ["aiProg", "aiModel", "aiTime", "aiMask"].forEach((id) => $("#" + id)?.addEventListener("input", aiForm));
  $("#aiMask").onchange = aiForm;
  $("#aiText").oninput = (e) => (AI.text = e.target.value);
  $("#aiText").onkeydown = (e) => { if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) aiRun("ask"); };
  $("#aiSend").onclick = () => aiRun("ask");
  $$("#aiSeg button", b).forEach((x) => (x.onclick = () => { AI.task = x.dataset.t; drawAI(); }));
  $("#aiCycle")?.addEventListener("change", (e) => { AI.cycle = e.target.value; });
  $("#aiEv")?.addEventListener("change", (e) => { AI.ev = e.target.value; });
  $("#aiGo")?.addEventListener("click", () => aiRun(AI.task));
  b.onclick = (e) => {
    if (e.target.closest("#aiStop")) return aiCancel();
    const a = e.target.closest("a.cyc"); if (a) openDetail(a.dataset.id);   // the power cycle that was reviewed
  };
}
function aiForm() {
  AI.form = { program: $("#aiProg").value, model: $("#aiModel").value, timeout_s: $("#aiTime").value, mask: $("#aiMask").checked };
}
async function aiSave() {
  aiForm();
  const f = AI.form, msg = $("#aiSetMsg");
  try {
    AI.st = await api("/api/ai/settings", { method: "POST", body: JSON.stringify({ ...f, program: f.program.trim(), timeout_s: +f.timeout_s }) });
    AI.form = null; drawAI(); toast("AI settings saved");
  } catch (e) { msg.textContent = e.message; msg.style.color = "var(--bad)"; }
}
async function aiTest() {
  if (AI.busy) return AI.busy.task === "test" ? aiCancel() : toast("The AI is still answering");
  const job = aiJob();
  AI.busy = { task: "test", job, t0: Date.now() }; AI.steps = []; AI.report = "";
  drawAI();
  const poll = setInterval(async () => {
    try {
      const p = await api(`/api/ai/progress/${encodeURIComponent(job)}`);
      if (AI.busy?.job === job && p.steps?.length >= AI.steps.length) AI.steps = p.steps;
    } catch { /* finished meanwhile */ }
    const ul = $("#aiSteps"); if (ul && AI.busy?.job === job) ul.innerHTML = aiStepsHtml();
  }, 600);
  try {
    const r = await api("/api/ai/test", { method: "POST", body: JSON.stringify({ job }) });
    AI.steps = r.steps; AI.report = r.report; AI.st = r.status;
  } catch (e) {
    AI.steps = [...(AI.steps || []), { key: "end", label: e.data?.cancelled ? "Stopped" : "Test failed", ok: e.data?.cancelled ? null : false, detail: e.data?.cancelled ? "" : e.message }];
  } finally { clearInterval(poll); AI.busy = null; }
  try { AI.st = await api("/api/ai"); } catch { /* keep the last */ }
  if (aiOpen()) drawAI();
}
async function aiRun(task) {
  if (AI.busy) return toast("The AI is still answering");
  const body = { task, job: aiJob() };
  let label = "";
  if (task === "ask") {
    body.text = AI.text.trim();
    if (!body.text) return toast("Type a question first");
  } else {
    if (!S.c) return;
    body.case = S.c.id;
    if (task === "review") {
      const it = S.c.items.find((x) => x.id === AI.cycle); if (!it) return toast("Choose a power cycle");
      body.cycle = it.id; label = `${cycLink(it)} · ${esc(fmt(it.time, false))} · ${esc(it.subtype)}`;
    } else if (task === "explain") {
      const ev = (AI.ids || []).find((x) => aiEvKey(x) === AI.ev); if (!ev) return toast("Choose an event ID");
      Object.assign(body, { provider: ev.p, eid: ev.e, log: ev.k });
      label = `<span class="mono">${esc(`${ev.p} ${ev.e}`)}</span>`;
    } else label = esc(S.c.case_name);
  }
  AI.busy = { task, job: body.job, t0: Date.now() };
  if (aiOpen()) drawAI();
  const tick = setInterval(() => { const c = $("#aiClock"); if (c && AI.busy) c.textContent = fmtDur((Date.now() - AI.busy.t0) / 1000); }, 500);
  let r;
  try { r = await api("/api/ai/ask", { method: "POST", body: JSON.stringify(body) }); }
  catch (e) { r = { error: e.data?.cancelled ? "Stopped" : e.message, errorOnly: true }; }
  finally { clearInterval(tick); AI.busy = null; }
  AI.res[task] = { ...r, case: body.case, label };
  if (aiOpen()) drawAI();
  else toast(r.ok ? "The AI answered · open the AI panel to see it" : `AI: ${r.error || "no answer"}`);
}
async function aiCancel() {
  const b = AI.busy; if (!b) return;
  try { await api(`/api/ai/cancel/${encodeURIComponent(b.job)}`, { method: "POST", body: "{}" }); } catch { /* it finished */ }
}
function aiReportText() {
  const mark = { true: "✓", false: "✗", null: "–" };
  return ["LENS AI connection test", ...(AI.steps || []).map((x) => `${mark[x.ok]} ${x.label}: ${x.detail}`)].join("\n");
}
async function aiCopy(text) {
  try { await navigator.clipboard.writeText(text); }
  catch {
    const ta = document.createElement("textarea"); ta.value = text; document.body.appendChild(ta); ta.select();
    document.execCommand("copy"); ta.remove();
  }
  toast("Report copied");
}

$("#aiBtn")?.addEventListener("click", () => openAI());
