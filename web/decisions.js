/* LENS - the AI decision layer in a case.
   A power cycle's panel: one AI card at the top - the likely cause, the AI's summary of this power cycle, "Is this the
   cause?" for the engineer, a question about it, and (folded) how LENS decided.
   The AI panel (the sparkle button): Summary - the whole case, or the power cycles you choose, each with its decision -
   and, under Learning, the case's event types the rules lack. lens/decision.py does the deciding. Loaded after ai.js. */
"use strict";

const DEC = { view: null, for: null, p: null, busy: null, prog: null, fix: null, fixCause: null, ask: null, more: null,
  case: null, mode: "case", cp: null, sel: {}, allTypes: false };
const SUM_MAX = 30;   // power cycles one summary reads at most: the AI reads each one it has not read yet
const DEC_STATUS = { agree: ["Agreed", "d-agree"], partial: ["Rules + model", "d-partial"], review: ["Needs review", "d-review"],
  confirmed: ["Engineer", "d-conf"] };
const DEC_CAUSES = ["drive", "software", "user", "power", "unknown"];
const DEC_SAY = { drive: "the drive", software: "software", user: "a person", power: "a power loss", unknown: "can't tell" };
const DEC_WHY = { drive: "Why the drive?", software: "Why software?", user: "Why do you think a person did it?", power: "Why a power loss?" };
const DEC_COULD = { drive: "Could it be the drive?", software: "Could software have caused it?", user: "Could a person have done it?",
  power: "Could it be a power loss?" };

/* ------------------------------------------------------------------ the case's decisions, from the server */
function decLoad(force) {
  const id = S.c?.id; if (!id) return Promise.reject(new Error("No case open"));
  if (force || DEC.for !== id || !DEC.p) {
    DEC.for = id;
    const p = api(`/api/cases/${encodeURIComponent(id)}/ai`).then((v) => {
      if (DEC.for === id) DEC.view = v;
      if (AI.st) AI.st.model = v.model;   // the freshest model card, for Learning
      return v;
    });
    DEC.p = p;
    p.catch(() => { if (DEC.p === p) DEC.p = null; });
  }
  return DEC.p;
}
function decRefresh() { if (S.c) decLoad(true).then(decRedraw).catch(() => { /* shown when opened */ }); }
function decRedraw() {
  refreshCycleSec();
  if (aiOpen() && (AI.view === "summary" || AI.view === "learn")) drawAI();
}
const decRow = (id) => DEC.view?.items.find((x) => x.id === id);
function decSet(row) {
  const v = DEC.view; if (!v || !row) return;
  const i = v.items.findIndex((x) => x.id === row.id); if (i >= 0) v.items[i] = row;
  v.counts = { agree: 0, partial: 0, review: 0, confirmed: 0 };
  v.items.forEach((x) => v.counts[x.decision.status]++);
  v.reviewed = v.items.filter((x) => x.reviewer).length;
}
const decValid = (rv) => !!(rv && rv.json && rv.reasons?.length && rv.found === rv.cited && rv.cause);
function decRefs(rv) {
  const refs = {};
  (rv?.reasons || []).forEach((rs) => rs.events.forEach((e) => (refs[e.tag] = { ok: e.ok, line: e.line, idx: e.idx })));
  return refs;
}
const decText = (rv) => (rv && decValid(rv) ? (AI.audience === "simple" ? rv.simple || rv.technical : rv.technical || rv.simple) : "");
function decChip(d) {
  const [l, cls] = DEC_STATUS[d.status] || ["—", ""];
  const icon = d.status === "agree" || d.status === "confirmed" ? ICON.check : d.status === "review" ? ICON.warn : "";
  return `<span class="chip dec ${cls}" title="${esc(d.why || "")}">${icon}${esc(l)}${d.cause ? ` · ${esc(aiCauseWord(d.cause))}` : ""}${d.probability != null ? `<em>${aiPct(d.probability)}</em>` : ""}</span>`;
}
/* the same, short (the picker's rows): needs review, the engineer's cause, else the cause decided */
function decMini(d) {
  if (d.status === "review") return `<span class="chip dec d-review" title="${esc(d.why || "")}">${ICON.warn}Needs review</span>`;
  if (d.status === "confirmed") return `<span class="chip dec d-conf" title="${esc(d.why || "")}">${ICON.check}${esc(aiCauseWord(d.cause))}</span>`;
  return aiCauseChip(d.cause);
}
/* why it needs review, in a few words: who says what */
function decWhyShort(x) {
  if (x.reviewer && !decValid(x.reviewer)) return "the AI's answer could not be checked";
  const said = [["the rules", x.rules?.cause], ["the model", x.model?.cause], ["the AI", decValid(x.reviewer) ? x.reviewer.cause : null]].filter(([, c]) => c);
  if (said.length && said.every(([, c]) => c === "unknown")) return "the logs cannot tell what caused it";
  const by = {};
  said.forEach(([w, c]) => (by[c] = by[c] || []).push(w));
  return Object.entries(by).map(([c, ws]) => `${ws.join(" and ")} ${c === "unknown" ? "can't tell" : `${ws.length > 1 || ws[0] === "the rules" ? "say" : "says"} ${DEC_SAY[c]}`}`).join(", ");
}

/* ------------------------------------------------------------------ the Overview's AI summary of the case
   The server writes it once, in the background, as soon as the case is analysed (or first opened, if the AI was not
   connected then) and keeps it with the case: opening the case again only reads it. While it is being written the card
   asks every 3 s. Write again asks for a new one. */
const OVS = { for: null, st: null, poll: null };
function ovSummary(again) {
  const cid = S.c?.id, key = `${cid}|${S.c?.generated}`; if (!$("#ovAI") || !cid) return;   // a new analysis: a new summary
  const kept = OVS.for === key && OVS.st;
  if (kept) ovDraw(); else $("#ovAI").innerHTML = ovShell('<span class="muted small">Loading…</span>');
  if (kept && OVS.st.state === "done" && !again) return;   // kept with the case: nothing to ask
  clearTimeout(OVS.poll);
  const req = again ? api("/api/ai/summary/again", { method: "POST", body: JSON.stringify({ case: cid }) })
    : api(`/api/cases/${encodeURIComponent(cid)}/ai/summary`);
  req.then((st) => {
    if (S.c?.id !== cid) return;
    const was = OVS.for === key ? OVS.st?.state : null;
    OVS.for = key; OVS.st = { ...st, t0: Date.now() - (st.seconds || 0) * 1000 };
    ovDraw();
    if (st.state === "writing") OVS.poll = setTimeout(() => { if ($("#ovAI") && S.c?.id === cid) ovSummary(); }, 3000);
    else if (was === "writing" && st.summary && DEC.for === cid && DEC.view) { DEC.view.summary = st.summary; decRedraw(); }
  }).catch((e) => { if (S.c?.id === cid && $("#ovAI")) $("#ovAI").innerHTML = ovShell(`<span class="muted small">${esc(e.message)}</span>`); });
}
const ovShell = (body, side = "") => `<div class="ovai-h"><span class="chip ai">${ICON.ai}AI</span><b>Summary</b><span class="spacer"></span>${side}</div><div class="ovai-b">${body}</div>`;
function ovDraw() {
  const box = $("#ovAI"), st = OVS.st; if (!box || !st) return;
  const sm = st.summary, simple = AI.audience === "simple", text = sm ? (simple ? sm.simple || sm.technical : sm.technical || sm.simple) : "";
  let body, side = "";
  if (st.state === "writing") {
    body = `<div class="aib-wait"><span class="dots"><i></i><i></i><i></i></span><span class="muted small">CodeMate is writing a short summary of this case… ${fmtDur((Date.now() - st.t0) / 1000)}</span><button class="lnk" data-ov="stop">Cancel</button></div>`;
  } else if (text) {   // and, when writing a new one failed or was stopped, a line saying so
    body = aiMd(text, null, sm.masked) + (st.error ? `<div class="ovai-err muted small">${st.error === "Stopped" ? "Writing a new one was stopped." : `Couldn't write a new one: ${esc(st.error)}.`} <button class="lnk" data-ov="again">Try again</button></div>` : "");
    side = `<span class="muted small" title="${esc(sm.seconds != null ? `written in ${sm.seconds} s` : "")}">${esc([aiWhen(sm.time), sm.model].filter(Boolean).join(" · "))}</span>
      <button class="lnk" data-ov="aud">${simple ? "For an engineer" : "In simple words"}</button><button class="lnk" data-ov="again">Write again</button>`;
  } else if (st.state === "error") {
    body = `<span class="muted small">${st.error === "Stopped" ? "Stopped." : `The AI could not write the summary: ${esc(st.error)}.`}</span> <button class="lnk" data-ov="again">${st.error === "Stopped" ? "Write it" : "Try again"}</button>`;
  } else {
    body = `<span class="muted small">${esc(st.why || "The AI is not connected")}. Once it is, a short summary of the case shows here.</span> <a data-ov="conn">Connection ›</a>`;
  }
  box.innerHTML = ovShell(body, side);
  box.classList.toggle("off", !text && st.state !== "writing");
  box.onclick = async (e) => {
    const b = e.target.closest("[data-ov]"); if (!b) return;
    const k = b.dataset.ov;
    if (k === "conn") return openAI({ view: "conn" });
    if (k === "aud") { AI.audience = simple ? "technical" : "simple"; return ovDraw(); }
    if (k === "again") return ovSummary(true);
    if (k === "stop" && st.job) {
      b.disabled = true;
      try { await api(`/api/ai/cancel/${encodeURIComponent(st.job)}`, { method: "POST", body: "{}" }); } catch { /* it finished */ }
      setTimeout(() => ovSummary(), 600);
    }
  };
}

/* ------------------------------------------------------------------ the AI card at the top of a power cycle's panel */
function aiCycleSec(it) {
  const box = $("#aiSec"); if (!box) return;
  box.dataset.id = it.id;
  decLoad().then(() => fillCycleSec(it.id))
    .catch((e) => { if (box.isConnected) box.innerHTML = `<div class="aib"><div class="muted small">${esc(e.message)}</div></div>`; });
}
/* the panel's sparkle button: to the AI card, and its summary asked for when there is none yet */
function aiCycleGo(id) {
  $("#aiSec")?.scrollIntoView({ behavior: "smooth", block: "start" });
  const x = decRow(id);
  if (x && !x.reviewer && AI.st?.ready && !aiAnyBusy()) decAsk(id);
}
function refreshCycleSec() { const box = $("#aiSec"); if (box?.dataset.id && DEC.view && DEC.for === S.c?.id) fillCycleSec(box.dataset.id); }
function fillCycleSec(id) {
  const box = $("#aiSec"); if (!box || box.dataset.id !== id) return;
  const x = decRow(id); if (!x) { box.innerHTML = ""; return; }
  const d = x.decision, rv = x.reviewer, cf = x.confirmed, ready = AI.st?.ready, simple = AI.audience === "simple";
  const reading = DEC.busy?.task === "review" && DEC.busy.cycle === id, text = decText(rv);
  const head = cf ? `<b>Cause</b>${aiCauseChip(cf.cause)}<span class="muted small">${esc(d.why)} · ${esc(aiWhen(cf.when))}</span><span class="spacer"></span><button class="lnk" data-undo="1">Undo</button>`
    : d.status === "review" ? `<b class="warn">Needs review</b><span class="muted small">${esc(decWhyShort(x))}</span>`
      : `<b>Likely cause</b>${aiCauseChip(d.cause, d.probability)}<span class="muted small">${d.status === "agree" ? "the rules, the model and the AI agree" : "the rules and the model agree"}</span>`;
  const sum = reading ? `<div class="aib-wait"><span class="dots"><i></i><i></i><i></i></span><span class="muted small">The AI is reading ${esc(id)}'s events… <b id="decClock2">${fmtDur((Date.now() - DEC.busy.t0) / 1000)}</b></span><button class="lnk" data-stop="1">Cancel</button></div>`
    : text ? aiMd(text, decRefs(rv), rv.masked)
      : rv ? `<div class="muted small">The AI's answer could not be checked${rv.problems?.length ? `: ${esc(rv.problems.join(" · "))}` : ""}. ${ready ? '<button class="lnk" data-sum="1">Ask again</button>' : ""}</div>`
        : ready ? `<div class="aib-go"><button class="btn small primary" data-sum="1" ${aiAnyBusy() ? "disabled" : ""}>${ICON.ai} Summarize with AI</button><span class="muted small">CodeMate reads this power cycle's own events and cites them</span></div>`
          : `<div class="muted small">The AI is not connected: the cause above is the rules' and the model's. <a data-ai="conn">Connect the AI ›</a></div>`;
  box.innerHTML = `<div class="aib ${cf ? "done" : d.status === "review" ? "rv" : ""}">
      <div class="aib-h"><span class="chip ai">${ICON.ai}AI</span>${head}</div>
      ${cf?.note ? `<div class="aib-note">“${esc(cf.note)}”</div>` : ""}
      <div class="aib-s">${sum}</div>
      ${cf ? "" : decEngHtml(x)}
      ${DEC.ask === id ? decAskHtml(x) : ""}
      ${DEC.more === id ? decMoreHtml(x) : ""}
      <div class="aib-f"><button class="lnk" data-tog="ask">${DEC.ask === id ? "Hide the question" : `Ask about ${esc(id)}`}</button>
        <button class="lnk" data-tog="more">${DEC.more === id ? "Hide how LENS decided" : "How LENS decided"}</button>
        ${text ? `<button class="lnk" data-aud="1">${simple ? "For an engineer" : "In simple words"}</button>` : ""}<span class="spacer"></span>
        ${rv ? `<span class="muted small">${esc([aiWhen(rv.time), rv.model].filter(Boolean).join(" · "))}</span>` : ""}</div></div>`;
  box.onclick = (e) => decCardClick(e, id);
  $("#decQ")?.addEventListener("keydown", (e) => { if (e.key === "Enter") decAskQ(id, e.target.value); });
}
function decEngHtml(x) {
  const d = x.decision, suggested = ["agree", "partial"].includes(d.status) ? d.cause : null;
  if (DEC.fix === x.id) {
    const sel = DEC.fixCause || suggested;
    return `<div class="aib-e fix"><div class="dec-l">${suggested ? "What caused it, then? Or keep it and add a note." : "What caused it?"}</div>
      <div class="causes">${DEC_CAUSES.map((c) => `<button class="chip cause ${AI_CAUSE[c][1]} ${c === sel ? "pick" : ""}" data-pick="${c}">${esc(aiCauseWord(c))}</button>`).join("")}</div>
      <input type="text" id="fixNote" maxlength="500" placeholder="A note for the next engineer (optional)">
      <div class="row fix-b"><span class="muted small">Your answer trains the model.</span><button class="btn ghost small" data-cancel="1">Cancel</button><button class="btn primary small" data-save="1" ${sel ? "" : "disabled"}>Save</button></div></div>`;
  }
  if (!suggested) return `<div class="aib-e"><span class="dec-l">What caused it?</span><div class="causes">${DEC_CAUSES.map((c) => `<button class="chip cause ${AI_CAUSE[c][1]}" data-pickopen="${c}">${esc(aiCauseWord(c))}</button>`).join("")}</div></div>`;
  return `<div class="aib-e"><span class="dec-l">Is this the cause?</span><span class="spacer"></span>
    <button class="btn primary small" data-ok="${suggested}">${ICON.check} Yes</button><button class="btn small" data-fix="1">No, or add a note…</button></div>`;
}
const decChatKey = (id) => `${S.c.id}|${id}|${AI.audience}`;
function decAskHtml(x) {
  const turns = AI.chats[decChatKey(x.id)] || [], busy = DEC.busy?.task === "chat" && DEC.busy.cycle === x.id;
  const last = [...turns].reverse().find((t) => t.role === "assistant"), lastQ = [...turns].reverse().find((t) => t.role === "user");
  const c = ["agree", "partial", "confirmed"].includes(x.decision.status) ? x.decision.cause : null;
  const sugg = c && c !== "unknown" ? [DEC_WHY[c], ...DEC_CAUSES.filter((k) => k !== c && k !== "unknown").slice(0, 2).map((k) => DEC_COULD[k])]
    : ["Was it the drive?", "Was it software?", "What would settle it?"];
  return `<div class="aib-q">
    <div class="sugg">${sugg.map((q) => `<button class="fchip" data-q="${esc(q)}" ${!AI.st?.ready || aiAnyBusy() ? "disabled" : ""}>${esc(q)}</button>`).join("")}</div>
    <div class="aib-in"><input type="text" id="decQ" placeholder="Ask about ${esc(x.id)}: e.g. is the app crash the cause?" ${busy ? "disabled" : ""}><button class="btn small" data-qgo="1" ${!AI.st?.ready || aiAnyBusy() ? "disabled" : ""}>${ICON.ai} Ask</button></div>
    ${busy ? `<div class="aib-wait"><span class="dots"><i></i><i></i><i></i></span><span class="muted small">Asking… <b id="decClock3">${fmtDur((Date.now() - DEC.busy.t0) / 1000)}</b></span><button class="lnk" data-stop="1">Cancel</button></div>`
      : last ? `<div class="aib-a">${lastQ ? `<div class="muted small">You asked: ${esc(lastQ.content)}</div>` : ""}${last.error ? `<div class="err" style="display:block">${esc(last.error)}</div>` : aiMd(last.content, last.refs, last.masked)}
        <button class="lnk" data-chat="1">Continue in the chat ›</button></div>` : ""}
    ${AI.st?.ready ? "" : `<div class="muted small">${esc(AI.st?.why || "The AI is not connected")}.</div>`}</div>`;
}
function decMoreHtml(x) {
  const r = x.rules, m = x.model, rv = x.reviewer, refs = decRefs(rv);
  return `<div class="aib-m">
    <div class="voices">
      <div class="voice"><span>Rules</span>${aiCauseChip(r.cause)}<small>${aiPct(r.confidence)} sure</small></div>
      <div class="voice"><span>ML model${m?.v ? ` v${m.v}` : ""}</span>${m ? aiCauseChip(m.cause, m.p) : '<span class="muted small">no model yet</span>'}<small>${m ? "most likely cause" : ""}</small></div>
      <div class="voice"><span>AI reviewer</span>${rv ? (decValid(rv) ? aiCauseChip(rv.cause, rv.confidence) : '<span class="chip warning">can\'t check</span>') : '<span class="muted small">not asked</span>'}<small>${esc(rv?.verdict ? TYPES[rv.verdict]?.label || rv.verdict : "")}</small></div>
    </div>
    ${rv?.reasons?.length ? `<div class="dec-l">What the AI saw <span class="muted small">· ${rv.found} of ${rv.cited} citation${rv.cited === 1 ? "" : "s"} found in this power cycle's lists · click one to see it</span></div>
      <ul class="reasons">${rv.reasons.map((rs) => `<li>${aiInline(rs.text, refs, rv.masked)} ${rs.events.map((e) => aiCite(e.tag, refs)).join("")}</li>`).join("")}</ul>` : ""}
    ${m ? `<div class="dec-l">The model's odds</div><div class="probs">${DEC_CAUSES.map((c) => `<div class="pb ${c === m.cause ? "on" : ""}"><span>${esc(aiCauseWord(c))}</span><div class="track"><b class="${AI_CAUSE[c][1]}" style="width:${Math.max(1, (m.probs?.[c] || 0) * 100)}%"></b></div><em>${aiPct(m.probs?.[c] || 0)}</em></div>`).join("")}</div>
      ${m.why?.length ? `<div class="why">${m.why.map(([w, s]) => `<span class="chip other" title="weight +${s}">${esc(w)}</span>`).join("")}</div>` : ""}` : ""}
    ${rv?.past?.length ? `<div class="dec-l">Past cases the AI was shown</div><ul class="past">${rv.past.map((p, i) => `<li><b>P${i + 1}</b> ${aiCauseChip(p.cause)} <span class="muted small">${esc(p.case_name)} ${esc(p.cycle)} · similarity ${p.similarity}</span></li>`).join("")}</ul>` : ""}
    ${rv?.answer ? `<details class="ai-det"><summary>The AI's answer as it came</summary><pre class="data">${esc(rv.answer)}</pre></details>` : ""}</div>`;
}
function decCardClick(e, id) {
  const t = e.target, on = (s) => t.closest(s);
  const ci = on(".cite[data-tag]"); if (ci) return aiGoCite(ci, id);
  if (on("[data-sum]")) return decAsk(id);
  if (on("[data-stop]")) return decCancel();
  const tg = on("[data-tog]");
  if (tg) { const k = tg.dataset.tog; DEC[k] = DEC[k] === id ? null : id; fillCycleSec(id); if (k === "ask" && DEC.ask === id) $("#decQ")?.focus(); return; }
  if (on("[data-aud]")) { AI.audience = AI.audience === "simple" ? "technical" : "simple"; return fillCycleSec(id); }
  if (on("[data-ai]")) return openAI({ view: on("[data-ai]").dataset.ai });
  const q = on("[data-q]"); if (q) return decAskQ(id, q.dataset.q);
  if (on("[data-qgo]")) return decAskQ(id, $("#decQ")?.value || "");
  if (on("[data-chat]")) return openAI({ view: "chat", cycle: id });
  if (on("[data-fix]")) { DEC.fix = id; DEC.fixCause = null; fillCycleSec(id); return $("#fixNote")?.focus(); }
  const po = on("[data-pickopen]"); if (po) { DEC.fix = id; DEC.fixCause = po.dataset.pickopen; fillCycleSec(id); return $("#fixNote")?.focus(); }
  if (on("[data-cancel]")) { DEC.fix = null; return fillCycleSec(id); }
  const p = on("[data-pick]");
  if (p) { const note = $("#fixNote")?.value || ""; DEC.fixCause = p.dataset.pick; fillCycleSec(id); if ($("#fixNote")) $("#fixNote").value = note; return; }
  if (on("[data-save]")) {
    const x = decRow(id), sel = DEC.fixCause || (["agree", "partial"].includes(x?.decision.status) ? x.decision.cause : null);
    return sel && decConfirm(id, sel, $("#fixNote")?.value || "");
  }
  const ok = on("[data-ok]"); if (ok) return decConfirm(id, ok.dataset.ok, "");
  if (on("[data-undo]")) return decConfirm(id, null, "");
}
/* the power cycle's panel, at its AI card */
function decOpen(id) {
  openDetail(id);
  setTimeout(() => $("#aiSec")?.scrollIntoView({ behavior: "smooth", block: "start" }), 120);
}

/* ------------------------------------------------------------------ asking about one power cycle */
async function decAsk(cycle) {
  if (aiAnyBusy()) return toast("The AI is still answering");
  const job = aiJob(), cid = S.c.id;
  DEC.busy = { task: "review", cycle, job, t0: Date.now() };
  decRedraw();
  const tick = setInterval(() => { const c = $("#decClock2"); if (c && DEC.busy) c.textContent = fmtDur((Date.now() - DEC.busy.t0) / 1000); }, 500);
  try {
    const r = await api("/api/ai/ask", { method: "POST", body: JSON.stringify({ task: "review", case: cid, cycle, job }) });
    if (!r.ok) toast(`AI: ${r.error || "no answer"}`);
    else if (DEC.for === cid) decSet(r.row);
  } catch (e) { toast(e.data?.cancelled ? "Stopped" : e.message); }
  finally { clearInterval(tick); DEC.busy = null; }
  decRedraw();
}
async function decAskQ(id, text) {
  text = (text || "").trim();
  if (!text) return toast("Type a question first");
  if (aiAnyBusy()) return toast("The AI is still answering");
  const key = decChatKey(id), cid = S.c.id, job = aiJob(), turns = (AI.chats[key] = AI.chats[key] || []);
  turns.push({ role: "user", content: text });
  DEC.busy = { task: "chat", cycle: id, job, t0: Date.now() };
  fillCycleSec(id);
  const tick = setInterval(() => { const c = $("#decClock3"); if (c && DEC.busy) c.textContent = fmtDur((Date.now() - DEC.busy.t0) / 1000); }, 500);
  try {
    const r = await api("/api/ai/chat", { method: "POST", body: JSON.stringify({ job, case: cid, cycle: id, audience: AI.audience,
      turns: turns.filter((t) => !t.error).map(({ role, content }) => ({ role, content })) }) });
    turns.push(r.ok ? { role: "assistant", content: r.answer, refs: r.refs, masked: r.masked, seconds: r.seconds, model: r.model }
      : { role: "assistant", content: "", error: r.error || "No answer" });
  } catch (e) { turns.push({ role: "assistant", content: "", error: e.data?.cancelled ? "Stopped" : e.message }); }
  finally { clearInterval(tick); DEC.busy = null; }
  fillCycleSec(id);
}
async function decCancel() {
  const b = DEC.busy; if (!b) return;
  try { await api(`/api/ai/cancel/${encodeURIComponent(b.job)}`, { method: "POST", body: "{}" }); } catch { /* finished */ }
}
async function decConfirm(id, cause, note) {
  const cid = S.c.id;
  try {
    const r = await api("/api/ai/confirm", { method: "POST", body: JSON.stringify({ case: cid, cycle: id, cause, note, by: aiUser() }) });
    DEC.fix = null; DEC.fixCause = null;
    if (DEC.for === cid) { decSet(r.row); if (DEC.view) DEC.view.model = r.model; }
    if (AI.st) AI.st.model = r.model;
    AI.lib = null;
    toast(!cause ? "Answer taken back" : r.trained ? `Saved · the model retrained itself: ${r.trained.promoted ? `v${r.trained.entry.v} is in use` : `v${r.trained.entry.v} did worse and was kept aside`}` : "Saved · it trains the model");
    if (r.trained) decRefresh(); else decRedraw();
  } catch (e) { toast(e.message); }
}

/* ------------------------------------------------------------------ the AI panel: Summary */
/* the Summary's picker: the case's shutdowns (sleeps are not judged), many, kept while the case is open */
function decSumPicker() {
  if (DEC.cp?.case !== S.c.id) DEC.cp = { case: S.c.id, key: "sum", multi: true, q: "", f: "all", sel: new Set(), review: true };
  DEC.cp.items = DEC.view.items.map((x) => ({ id: x.id, type: x.type, time: x.time, subtype: x.subtype, review: x.decision.status === "review",
    extra: decMini(x.decision) }));
  return DEC.cp;
}
/* what Summarize reads: the power cycles ticked, else the ones shown - a chip alone works as a preset (Hard: every hard
   shutdown) */
function decTarget() {
  const P = DEC.cp; if (!P) return [];
  if (P.sel.size) return P.items.filter((x) => P.sel.has(x.id)).map((x) => x.id);
  const m = /^([ts]?)\s*(\d+)$/i.exec(P.q.trim());   // an ID typed means that one (the list only puts the nearest next to it)
  if (m) return cpShown(P).filter((x) => +x.id.slice(1) === +m[2] && (!m[1] || x.id[0] === m[1].toUpperCase())).map((x) => x.id);
  return cpShown(P).map((x) => x.id);
}
const DEC_PL = { hard: ["hard shutdown", "hard shutdowns"], restart: ["restart", "restarts"], shutdown: ["normal shutdown", "normal shutdowns"],
  unknown: ["undetermined one", "undetermined"], review: ["one that needs review", "that need review"] };
function decSummaryHtml() {
  if (!S.c) return '<div class="note">Open a case: here the AI sums up the whole case, or the power cycles you choose, with what LENS decided about each.</div>';
  if (DEC.for !== S.c.id || !DEC.view) {
    decLoad().then(() => { if (aiOpen() && AI.view === "summary") drawAI(); })
      .catch((e) => { const b = $("#aiBody"); if (b && AI.view === "summary") b.innerHTML = `<div class="err" style="display:block">${esc(e.message)}</div>`; });
    return '<div class="loading"><div class="spin"></div></div>';
  }
  if (DEC.case !== S.c.id) { DEC.case = S.c.id; DEC.mode = "case"; }
  const v = DEC.view, c = v.counts, st = AI.st || {}, busy = DEC.busy?.task === "summarize";
  return `<div class="sum-st"><b>${esc(S.c.case_name)}</b><span class="muted small">${v.items.length} shutdowns</span><span class="spacer"></span>
      <span class="chip d-agree">${ICON.check}${c.agree + c.partial} agreed</span><span class="chip d-review">${ICON.warn}${c.review} need review</span><span class="chip d-conf">${c.confirmed} confirmed</span></div>
    <div class="sum-q"><span class="dec-l">What should the AI sum up?</span><div class="seg mini" id="sumMode">${[["case", "Whole case"], ["cycles", "Power cycles"]].map(([k, l]) => `<button data-m="${k}" class="${DEC.mode === k ? "on" : ""}">${l}</button>`).join("")}</div></div>
    ${DEC.mode === "cycles" ? cpHtml(decSumPicker()) : ""}
    <div class="sum-go"><div class="seg mini" id="sumAud" title="Who the summary is for">${[["technical", "Engineer"], ["simple", "Simple"]].map(([k, l]) => `<button data-a="${k}" class="${AI.audience === k ? "on" : ""}">${l}</button>`).join("")}</div>
      <span class="muted small" id="sumHint"></span><span class="spacer"></span>${busy ? decProgHtml() : `<button class="btn primary" id="sumGo">${ICON.ai} <span id="sumGoT"></span></button>`}</div>
    ${st.ready ? "" : `<div class="ai-gate">${ICON.info}<span>${esc(st.why || "The AI is not connected")}. <a data-go="conn">Connection ›</a></span></div>`}
    <div id="sumRes">${decSumResHtml()}</div>`;
}
/* the button says what it will sum up: the case, T5, the 6 hard shutdowns, 3 ticked ... */
function decSumGoState() {
  const go = $("#sumGo"); if (!go) return;
  const P = DEC.cp, ids = DEC.mode === "case" ? null : decTarget(), n = ids ? ids.length : 0;
  let label = "Summarize the case";
  if (ids) {
    const pl = !P.sel.size && !P.q.trim() && DEC_PL[P.f];
    label = n === 1 ? `Summarize ${ids[0]}` : P.sel.size ? `Summarize the ${n} ticked` : n === P.items.length ? `Summarize all ${n}`
      : pl ? `Summarize the ${n} ${pl[1]}` : `Summarize the ${n} shown`;
  }
  $("#sumGoT").textContent = label;
  const over = n > SUM_MAX;
  $("#sumHint").textContent = over ? `${SUM_MAX} at most: the AI reads each one` : ids && !n && P.q.trim() ? "No such power cycle: tick the ones you want" : "";
  go.disabled = !AI.st?.ready || !!aiAnyBusy() || (ids !== null && (!n || over));
}
function decSumResHtml() {
  const v = DEC.view, pick = (r) => (r ? (AI.audience === "simple" ? r.simple || r.technical : r.technical || r.simple) : "");
  const meta = (r) => `<div class="ai-meta muted small">${esc([aiWhen(r.time), r.seconds != null && `${r.seconds} s`, r.model].filter(Boolean).join(" · "))}</div>`;
  const dl = (k) => `<button class="btn small" data-dl="${k}" title="PDF, HTML, Excel, CSV or JSON - like the case's Export">${ICON.dl} Download</button>`;
  if (DEC.mode === "case") {
    const sm = v.summary;
    return sm ? `<div class="sum-r"><div class="sum-rh"><span class="dec-l">The whole case</span><span class="spacer"></span>${dl("case")}</div>${aiMd(pick(sm), null, sm.masked)}${meta(sm)}</div>` : "";
  }
  const res = DEC.sel[S.c.id]; if (!res) return "";
  const rows = res.ids.map(decRow).filter(Boolean);
  return `<div class="sum-r"><div class="sum-rh"><span class="dec-l">${rows.length} power cycle${rows.length === 1 ? "" : "s"}${res.summary ? " together" : ""}</span><span class="spacer"></span>${dl("sel")}</div>
    ${res.summary ? `${aiMd(pick(res.summary), null, res.summary.masked)}${meta(res.summary)}` : ""}
    <div class="sum-cards">${rows.map((x) => {
      const t = decText(x.reviewer);
      return `<div class="sum-c" data-id="${esc(x.id)}"><div class="sum-c-h"><b class="mono">${esc(x.id)}</b>${chip(x.type)}<span class="muted small">${fmt(x.time, false)}</span><span class="spacer"></span>${decChip(x.decision)}</div>
        ${t ? aiMd(t, decRefs(x.reviewer), x.reviewer.masked) : `<div class="muted small">${x.reviewer ? "The AI's answer could not be checked" : "Not read by the AI"}</div>`}
        <button class="lnk" data-open="${esc(x.id)}">Open ${esc(x.id)} ›</button></div>`;
    }).join("")}</div></div>`;
}
/* the case's Export dialog, set to what the summary covers and the AI part: the same formats as any export */
function decDownload(which) {
  if (which === "case") return openExport({ inc: { overview: true }, title: "AI summary of the case" });
  const res = DEC.sel[S.c.id]; if (!res) return;
  const label = `AI summary of ${res.ids.length === 1 ? res.ids[0] : `${res.ids.length} power cycles`}`;
  openExport({ ids: res.ids, inc: { ai: true }, title: label,
    ai: { label, summary: res.summary ? { technical: res.summary.technical, simple: res.summary.simple } : null } });
}
function decWireSummary() {
  const b = $("#aiBody");
  if (DEC.mode === "cycles" && DEC.cp) cpWire(b, DEC.cp, decSumGoState);
  decSumGoState();
  b.onclick = (e) => {
    const t = e.target, on = (s) => t.closest(s);
    if (on(".cp")) return;   // the picker handles its own clicks
    const m = on("#sumMode button"); if (m) { DEC.mode = m.dataset.m; return drawAI(); }
    const a = on("#sumAud button"); if (a) { AI.audience = a.dataset.a; return drawAI(); }
    if (on("#sumGo")) return decSummarize();
    if (on("#decStop")) return decCancel();
    if (on("[data-go]")) { AI.view = on("[data-go]").dataset.go; return drawAI(); }
    const d = on("[data-dl]"); if (d) return decDownload(d.dataset.dl);
    const o = on("[data-open]"); if (o) return decOpen(o.dataset.open);
    const ci = on(".cite[data-tag]"); if (ci) return aiGoCite(ci, ci.closest(".sum-c")?.dataset.id);
    const cy = on("a.cyc"); if (cy) return decOpen(cy.dataset.id);
  };
}
function decProgHtml() {
  const p = DEC.prog || {}, b = DEC.busy || {}, pct = p.total ? Math.round((p.done / p.total) * 100) : 0;
  const what = b.task === "learn-all" ? `Learning ${p.current || "…"}` : p.current === "the summary" ? "Writing the summary" : p.current ? `Reading ${p.current}` : "Starting";
  return `<div class="dec-prog"><span class="spin ai-sp"></span><span>${esc(what)}${p.total ? ` · ${Math.min(p.done + 1, p.total)} of ${p.total}` : ""}</span>
    <div class="bar"><b style="width:${pct}%"></b></div><button class="btn ghost small" id="decStop">Cancel</button></div>`;
}
async function decPoll(job) {
  try {
    const p = await api(`/api/ai/progress/${encodeURIComponent(job)}`);
    if (p.batch && DEC.busy?.job === job) { DEC.prog = p.batch; const el = $(".dec-prog"); if (el) el.outerHTML = decProgHtml(); }
  } catch { /* finished */ }
}
async function decSummarize() {
  if (aiAnyBusy()) return toast("The AI is still answering");
  const cid = S.c.id, ids = DEC.mode === "case" ? null : decTarget(), job = aiJob();
  if (ids && !ids.length) return toast("Choose at least one power cycle");
  if (ids && ids.length > SUM_MAX) return toast(`${SUM_MAX} power cycles at most at a time`);
  DEC.busy = { task: "summarize", job, t0: Date.now() }; DEC.prog = { done: 0, total: null, current: null };
  if (aiOpen()) drawAI();
  const poll = setInterval(() => decPoll(job), 800);
  try {
    const r = await api("/api/ai/summarize", { method: "POST", body: JSON.stringify({ case: cid, cycles: ids, job }) });
    if (DEC.for === cid) DEC.view = r.view;
    if (ids) DEC.sel[cid] = { ids: r.ids, summary: r.summary };
    else if (r.summary && OVS.for === `${cid}|${S.c?.generated}`) { OVS.st = { state: "done", summary: r.summary }; ovDraw(); }   // the Overview shows it too
    const bad = [r.stopped && "Stopped", r.failed && `${r.failed} could not be read`, r.error].filter(Boolean);
    if (bad.length) toast(bad.join(" · "));
  } catch (e) { toast(e.data?.cancelled ? "Stopped" : e.message); }
  finally { clearInterval(poll); DEC.busy = null; DEC.prog = null; }
  decRedraw();
}

/* ------------------------------------------------------------------ the AI panel: Learning - the case's new event types */
function decTypesSecHtml() {
  if (!S.c) return "";
  if (DEC.for !== S.c.id || !DEC.view) {
    decLoad().then(() => { if (aiOpen() && AI.view === "learn") drawAI(); }).catch(() => { /* shown when opened */ });
    return '<div class="sec"><h4>New event types in this case</h4><div class="loading"><div class="spin"></div></div></div>';
  }
  const v = DEC.view, k = v.new_events.filter((x) => !x.learned && x.er + x.wa > 0).length;
  return `<div class="sec"><h4 class="h4row"><span>New event types in this case · ${v.new_events.length}</span>
      ${k && DEC.busy?.task !== "learn-all" ? `<button class="btn small" id="decLearnAll" ${!AI.st?.ready || aiAnyBusy() ? "disabled" : ""} title="Those Windows logged as errors or warnings">${ICON.ai} Learn ${k}</button>` : ""}</h4>
    ${DEC.busy?.task === "learn-all" ? decProgHtml() : ""}${decTypesHtml(v)}</div>`;
}
function decTypesHtml(v) {
  const all = v.new_events, rows = DEC.allTypes ? all : all.slice(0, 5), ready = AI.st?.ready;
  const since = v.learned_since ? `<div class="flagbox info">${ICON.info}<span>${v.learned_since} event type${v.learned_since > 1 ? "s" : ""} learned since this case was analysed. <a id="decAgain">Analyze it again</a> to use ${v.learned_since > 1 ? "them" : "it"} in its rules.</span></div>` : "";
  if (!all.length) return since + '<div class="muted small">Every event type in this case is in LENS\'s rules.</div>';
  return `${since}<div class="muted small" style="margin:-4px 0 6px">Event IDs LENS's rules do not use. The AI says what each means and how serious it is; learned types join the rules, and the model learns their weight.</div>
    <div class="types">${rows.map((x) => {
      const L = x.learned, asking = DEC.busy?.event === `${x.provider}|${x.eid}`;
      return `<div class="ty ${L?.status === "rejected" ? "off" : ""}"><div class="ty-h"><b class="mono">${eidTag(x.eid, x.provider)}</b><span class="ty-p">${esc(x.provider.replace("Microsoft-Windows-", ""))}</span>
          <span class="muted small">${x.n.toLocaleString()}×</span>${x.er ? `<span class="chip error">${x.er} errors</span>` : ""}${x.wa ? `<span class="chip warning">${x.wa} warnings</span>` : ""}<span class="spacer"></span>
          ${asking ? '<span class="dots sm"><i></i><i></i><i></i></span>' : L ? `<button class="lnk" data-learned="${esc(JSON.stringify({ provider: x.provider, eid: x.eid, status: L.status === "rejected" ? "active" : "rejected" }))}">${L.status === "rejected" ? "Put back" : "Reject"}</button>`
            : `<button class="btn ghost small" data-learn="${esc(JSON.stringify({ provider: x.provider, eid: x.eid, log: x.log }))}" ${!ready || aiAnyBusy() ? "disabled" : ""}>${ICON.ai} Learn</button>`}</div>
        ${L ? `<div class="ty-l"><b>${esc(L.title || "")}</b> <span class="chips"><span class="chip other">${esc(L.category)}</span><span class="chip ${aiSevCls[L.severity] || "nodata"}">${esc(L.severity)}</span>${L.drive_related ? '<span class="chip samp">drive</span>' : ""}</span><div class="muted small">${esc(L.meaning || "")}</div></div>`
          : `<div class="muted small ty-m">${x.known_title ? `LENS: ${esc(x.known_title)} · ` : ""}${x.msg ? `Windows: “${esc(x.msg)}”` : "No message text"}</div>`}</div>`;
    }).join("")}</div>${all.length > 5 ? `<button class="lnk" id="decMoreTypes">${DEC.allTypes ? "Show fewer" : `Show all ${all.length}`}</button>` : ""}`;
}
/* Learning's clicks on the case's event types: true when handled */
function decTypesClick(e) {
  const t = e.target;
  if (t.closest("#decLearnAll")) { decLearnAll(); return true; }
  if (t.closest("#decStop")) { decCancel(); return true; }
  if (t.closest("#decMoreTypes")) { DEC.allTypes = !DEC.allTypes; drawAI(); return true; }
  if (t.closest("#decAgain")) { decAgain(t.closest("#decAgain")); return true; }
  const ln = t.closest("[data-learn]"); if (ln) { decLearn(JSON.parse(ln.dataset.learn)); return true; }
  return false;
}
async function decLearn(ev) {
  if (aiAnyBusy()) return toast("The AI is still answering");
  const job = aiJob(), cid = S.c.id;
  DEC.busy = { task: "explain", event: `${ev.provider}|${ev.eid}`, job, t0: Date.now() };
  decRedraw();
  try {
    const r = await api("/api/ai/ask", { method: "POST", body: JSON.stringify({ task: "explain", case: cid, job, ...ev }) });
    if (!r.ok) toast(`AI: ${r.error || "no answer"}`);
    else if (r.learned) toast(`Learned: ${r.learned.title} · ${r.learned.category}, ${r.learned.severity}`);
    else toast(`Not learned: ${(r.checked?.problems || ["the answer was not the JSON asked for"]).join(" · ")}`);
  } catch (e) { toast(e.data?.cancelled ? "Stopped" : e.message); }
  finally { DEC.busy = null; AI.learned = null; }
  decRefresh();
}
async function decLearnAll() {
  if (aiAnyBusy()) return toast("The AI is still answering");
  const job = aiJob(), cid = S.c.id;
  DEC.busy = { task: "learn-all", job, t0: Date.now() }; DEC.prog = { done: 0, total: null, current: null };
  decRedraw();
  const poll = setInterval(() => decPoll(job), 800);
  try {
    const r = await api("/api/ai/learn-all", { method: "POST", body: JSON.stringify({ case: cid, job }) });
    if (DEC.for === cid) DEC.view = r.view;
    toast(`${r.done} of ${r.total} event types learned${r.failed ? ` · ${r.failed} failed` : ""}${r.stopped ? " · stopped" : ""}`);
  } catch (e) { toast(e.data?.cancelled ? "Stopped" : e.message); }
  finally { clearInterval(poll); DEC.busy = null; DEC.prog = null; AI.learned = null; }
  decRedraw();
}
async function decAgain(a) {
  a.textContent = "Analysing…"; a.style.pointerEvents = "none";
  const id = S.c.id;
  try {
    await api(`/api/cases/${encodeURIComponent(id)}/reanalyze`, { method: "POST", body: JSON.stringify({ job: aiJob() }) });
    toast("Analysed again with what LENS has learned");
    DEC.p = null;
    await openCase(id);
    decRefresh();
  } catch (e) { toast(e.message); a.textContent = "Analyze it again"; a.style.pointerEvents = ""; }
}
