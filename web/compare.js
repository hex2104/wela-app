/* LENS - Timeline, Compare: a power cycle that failed beside one that passed. The server reads both the same way, counts
   in the whole case what only the failed one has, and words the answer (lens/compare.py); this draws it from simple to
   detailed: the answer, four questions where "Yes" is good, the minutes around both, what only the failed one logged, and
   every event of both. Loaded after ai.js. */
"use strict";

const CMP = { case: null, data: null, fail: null, pass: null, ask: 0 };
const CMP_SEV = { missing: 3, reset: 3, error: 3, slow: 2, warning: 2 };

/* the Compare view on this pair; without one LENS picks: the most telling failure, and the closest one that passed */
function openCompare(fail = null, pass = null) {
  Object.assign(CMP, { case: S.c.id, fail, pass });
  S.tl = S.tl || {}; S.tl.view = "compare";
  closeDrawer(); S.tab = "timeline"; renderCase();
  scrollTo(0, 0);                              // the answer is at the top, the link to it was not
  $("#tabBody .seg .on")?.focus({ preventScroll: true });
}
function tabCompare() {
  if (CMP.case !== S.c.id) Object.assign(CMP, { case: S.c.id, fail: null, pass: null });
  $("#tabBody").innerHTML = `<div class="card"><div class="card-h cmp-h">${tlSeg()}<span class="spacer"></span><button class="lnk" id="cmpAI" hidden>${ICON.ai} Ask the AI about this</button></div>
    <div class="card-b" id="cmpB"><div class="loading"><div class="spin"></div>Comparing…</div></div></div>`;
  wireTlSeg();
  window.onresize = () => { if (S.tab === "timeline" && $("#cmpStrip")) cmpStrip(CMP.data.view); };
  cmpLoad();
}
async function cmpLoad() {
  const n = ++CMP.ask, cid = S.c.id, q = new URLSearchParams();
  if (CMP.fail) q.set("fail", CMP.fail);
  if (CMP.fail && CMP.pass) q.set("pass", CMP.pass);
  const mine = () => n === CMP.ask && S.c?.id === cid && $("#cmpB");
  try {
    const d = await api(`/api/cases/${encodeURIComponent(cid)}/compare?${q}`);
    if (!mine()) return;
    CMP.data = d;
    if (d.view) { CMP.fail = d.view.fail.id; CMP.pass = d.view.pass.id; }
    cmpDraw();
  } catch (e) { if (mine()) $("#cmpB").innerHTML = `<div class="err" style="display:block">${esc(e.message)}</div>`; }
}
const cmpHl = (hl) => (isHl(hl) ? `<span class="chip ${HL_CLS[hl]}" title="${hl === "yes" ? "Named in the event" : "The event names no drive; it is the only one in the log"}">${esc(HV())}</span>` : "");
const cmpMins = (s) => (s % 60 ? `${s} s` : `${s / 60} min`);
function cmpDraw() {
  const d = CMP.data, v = d.view, by = new Map(S.c.items.map((x) => [x.id, x]));
  if (!v) {
    $("#cmpAI").hidden = true;
    $("#cmpB").innerHTML = `<div class="empty">${!d.failed.length ? "No power cycle in this case failed, so there is nothing to compare."
      : "No power cycle in this case passed (no orderly stop, and no sleep that woke), so there is nothing to set the failure beside."}</div>`;
    return;
  }
  const opt = (id) => { const x = by.get(id); return `<option value="${esc(id)}">${esc([id, startOf(x) && fmt(startOf(x), false).slice(5), x.subtype].filter(Boolean).join(" · "))}</option>`; };
  const group = (label, ids, type) => { const l = ids.filter((i) => by.get(i)?.type === type); return l.length ? `<optgroup label="${label}">${l.map(opt).join("")}</optgroup>` : ""; };
  const F = v.fail.id, P = v.pass.id, mins = cmpMins(v.window_s);
  const head = (id, cls, word, sel, options) => `<th scope="col" class="${cls}"><div>${cycLink(by.get(id), id)} <b>${word}</b></div><select id="${sel}" aria-label="${word} power cycle">${options}</select></th>`;
  const says = (a) => `<td class="${a.ok ? "ok" : a.ok === false ? "bad" : ""}"><div>${a.ok ? ICON.check : a.ok === false ? ICON.warn : ICON.info}<span><b>${a.ok ? "Yes." : a.ok === false ? "No." : "Not in the log."}</b> <span class="cmp-x">${
    a.idx != null ? `<a class="lnk2" role="button" tabindex="0" data-ctx="${a.idx}" title="Show the events around it">${esc(a.text)}</a>` : esc(a.text)}</span></span></div></td>`;
  $("#cmpB").innerHTML = `
    <div class="cmp-a"><p>${aiInline(v.answer)}</p>${v.pattern ? `<p class="cmp-p">${aiInline(v.pattern)}</p>` : ""}</div>
    <div class="tbl-wrap"><table class="t cmp-q"><thead><tr><td></td>
      ${head(F, "bad", "failed", "cmpF", group("Hard shutdowns", d.failed, "hard") + group("Undetermined", d.failed, "unknown"))}
      ${head(P, "ok", "passed", "cmpP", group("Shutdowns", d.passed, "shutdown") + group("Restarts", d.passed, "restart") + group("Sleeps that woke", d.passed, "sleep"))}</tr></thead>
      <tbody>${v.questions.map((x) => `<tr class="${x.fail.ok === x.pass.ok ? "same" : ""}"><th scope="row">${esc(x.q)}</th>${says(x.fail)}${says(x.pass)}</tr>`).join("")}</tbody></table></div>
    <h4>The ${mins} before and after</h4>
    <p class="cmp-k muted small">Each mark is an event: <i class="s3"></i> error <i class="s2"></i> warning <i class="s0"></i> normal. Point at one to read it.</p>
    <div id="cmpStrip" class="cmp-strip"></div>
    ${v.only.length ? `<h4>Warnings and errors that only ${F} had</h4>
      <div class="tbl-wrap"><table class="t cmp-o"><thead><tr><th>Event</th><th>Times</th><th title="How many of this case's hard shutdowns had it in the ${mins} before">Seen before failures</th><th title="How many of this case's ${esc(v.kind)} had it in the ${mins} before">Seen before ${esc(v.kind)}</th></tr></thead><tbody>
      ${v.only.map((x) => `<tr class="click ${isHl(x.hl) ? "sam" : ""}" data-ctx="${x.idx}"><td><span class="mono">${eidTag(x.eid, x.provider)}</span> ${esc(x.label)} <span class="chips">${cmpHl(x.hl)}${stateChip(x.state)}</span></td>
        <td>${x.n.toLocaleString()}</td><td><b>${x.failed.toLocaleString()}</b> of ${v.of.failed.toLocaleString()}</td><td><b>${x.passed.toLocaleString()}</b> of ${v.of.passed.toLocaleString()}</td></tr>`).join("")}</tbody></table></div>` : ""}
    <h4>Every event of both</h4><div id="cmpAll">${cmpAllHtml(v)}</div>`;
  $("#cmpF").value = F; $("#cmpP").value = P;
  $("#cmpF").onchange = (e) => { CMP.fail = e.target.value; CMP.pass = null; cmpLoad(); };   // the closest one that passed, again
  $("#cmpP").onchange = (e) => { CMP.pass = e.target.value; cmpLoad(); };
  if (S.c.counts.hard < 2) $(".cmp-p")?.classList.add("muted");
  cmpStrip(v);
  $("#cmpAI").hidden = false;
  $("#cmpAI").onclick = () => { AI.text = `Why did ${F} fail when ${P} did not?`; openAI({ view: "chat", cycle: F }); };
  $$("#cmpAll .lc-b").forEach((b, i) => { if (i % 2 === 0) b.scrollTop = b.scrollHeight; });    // "before" opens at the power-off
  $("#cmpB").onclick = (e) => {
    const a = e.target.closest("a.cyc"); if (a) return openDetail(a.dataset.id);
    const c = e.target.closest("[data-ctx]"); if (c) openContext(c.dataset.ctx, "Events around this moment");
  };
}

/* the minutes around both, one above the other on the same scale: the drive's events, then everything else. Errors fill
   their row, warnings most of it, the rest is a short grey tick, so it reads without the colours too */
function cmpStrip(v) {
  const box = $("#cmpStrip"); if (!box) return;
  const W = Math.max(520, box.clientWidth), LW = 128, GAP = 34, half = (W - LW - GAP) / 2, w = v.window_s, RH = 17, out = [];
  const xb = (o) => LW + half + Math.min(0, Math.max(-1, o / w)) * half, xa = (o) => LW + half + GAP + Math.min(1, Math.max(0, o / w)) * half;
  const sleeps = v.kind.startsWith("sleeps"), top = 18, y = (s, r) => top + s * (2 * RH + 16) + r * (RH + 2), H = y(1, 1) + RH + 18;
  const min = cmpMins(w), step = w / 5, sec = (s) => (step % 60 ? `${s}s` : `${s / 60}m`);
  out.push(`<text x="${LW + half}" y="11" text-anchor="end" class="b">${sleeps ? "Asleep" : "Power-off"}</text><text x="${xa(0)}" y="11" class="b">${sleeps ? "Back on" : "Next start"}</text>`);
  for (let i = 1; i <= 5; i++) {
    out.push(`<line x1="${xb(-i * step)}" x2="${xb(-i * step)}" y1="${top}" y2="${H - 16}"/><line x1="${xa(i * step)}" x2="${xa(i * step)}" y1="${top}" y2="${H - 16}"/>`,
      `<text x="${xb(-i * step)}" y="${H - 3}" text-anchor="${i === 5 ? "start" : "middle"}">−${sec(i * step)}</text><text x="${xa(i * step)}" y="${H - 3}" text-anchor="${i === 5 ? "end" : "middle"}">+${sec(i * step)}</text>`);
  }
  [[v.fail, "failed", "var(--bad)"], [v.pass, "passed", "var(--ok)"]].forEach(([s, word, col], k) => {
    out.push(`<text x="0" y="${y(k, 0) + 21}" class="id" style="fill:${col}">${s.id} ${word}</text><text x="${LW - 8}" y="${y(k, 0) + 12}" text-anchor="end">Drive</text><text x="${LW - 8}" y="${y(k, 1) + 12}" text-anchor="end">Other</text>`);
    [0, 1].forEach((r) => out.push(`<rect class="lane" x="${LW}" y="${y(k, r)}" width="${half}" height="${RH}" rx="3"/><rect class="lane" x="${xa(0)}" y="${y(k, r)}" width="${half}" height="${RH}" rx="3"/>`));
    if (s.covers < w - 1) out.push(`<rect class="before" x="${LW}" y="${y(k, 0)}" width="${Math.max(0, xb(-s.covers) - LW)}" height="${2 * RH + 2}" rx="3"><title>Before this session</title></rect>`);
    out.push(`<line class="edge" x1="${LW + half}" x2="${LW + half}" y1="${y(k, 0) - 2}" y2="${y(k, 1) + RH + 2}" style="stroke:${col}"/>`);
    [[s.before, xb, "before"], [s.after, xa, "after"]].forEach(([evs, x, word2]) => [...evs].sort((a, b) => (CMP_SEV[a.state] || 0) - (CMP_SEV[b.state] || 0)).forEach((e) => {
      const sev = CMP_SEV[e.state] || 0, r = e.kind === "drive" ? 0 : 1, h = sev === 3 ? RH : sev === 2 ? RH - 5 : 7;
      const tip = `<b>${e.eid} · ${esc(e.label)}</b>${esc(e.text || e.provider)}<br>${s.id} · ${fmtOff(e.off)} ${word2 === "before" ? "before it went off" : "after it came back"}`;
      out.push(`<rect class="ev s${sev}" data-ctx="${e.idx}" data-tip="${esc(tip)}" x="${x(e.off) - 1.5}" y="${y(k, r) + (RH - h) / 2}" width="${sev ? 4 : 3}" height="${h}" rx="1"/>`);
    }));
  });
  const say = (s) => { const bad = s.before.filter((e) => CMP_SEV[e.state]).length; return `${s.id}: ${s.before.length} events before, ${bad} of them warnings or errors, ${s.after.length} after`; };
  box.innerHTML = `<svg viewBox="0 0 ${W} ${H}" width="${W}" height="${H}" role="img" aria-label="${esc(`Events in the ${min} before and after. ${say(v.fail)}. ${say(v.pass)}.`)}">${out.join("")}</svg>`;
  const tt = $("#tooltip"), svg = box.firstElementChild;
  svg.onmousemove = (e) => {
    const n = e.target.closest(".ev"); if (!n) { tt.style.opacity = 0; return; }
    tt.innerHTML = n.dataset.tip; tt.style.opacity = 1;
    tt.style.left = Math.min(innerWidth - 310, e.clientX + 14) + "px"; tt.style.top = e.clientY + 14 + "px";
  };
  svg.onmouseleave = () => (tt.style.opacity = 0);
}

/* every event of both, side by side: before, then after */
function cmpAllHtml(v) {
  const row = (e) => `<div class="lr ${CMP_SEV[e.state] ? esc(e.state) : ""}" data-ctx="${e.idx}" title="${esc(e.text)}"><div class="lo"><b>${fmtOff(e.off) || "0s"}</b></div>
    <div class="lx"><div>${eidTag(e.eid, e.provider, "mono")} ${esc(e.label || e.provider.replace("Microsoft-Windows-", ""))}</div><div class="lt">${esc(e.text) || "&nbsp;"}</div></div></div>`;
  const list = (s, k, title, i) => `<div class="lc"><div class="lc-h"><b>${title}</b><span class="muted small">${s[k].length.toLocaleString()} event${s[k].length === 1 ? "" : "s"}</span></div>
    <div class="lc-b">${s[k].map(row).join("") || '<div class="lempty">Nothing logged</div>'}${s.cut[i] ? `<div class="lmore">${s.cut[i].toLocaleString()} more that are no warning or error</div>` : ""}</div></div>`;
  const mins = cmpMins(v.window_s);
  return [v.fail, v.pass].map((s) => `<div class="cmp-col">${list(s, "before", `${s.id}, last ${mins} before`, 0)}${list(s, "after", `${s.id}, first ${mins} after`, 1)}</div>`).join("");
}
