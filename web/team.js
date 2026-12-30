/* LENS for a team (lens/teamserver.py): one PC runs LENS, everybody opens it in a browser. What the page does differently then:
     logs         are chosen or dropped here and sent to the PC that runs LENS, which analyses them in turn
     the list     shows whose case each one is, everybody's or only one's own, and the analyses under way
     the pulse    a small question every few seconds: what colleagues did since - a new case, an answer, a new model
     the list of  people who may sign in, kept by an admin
   With LENS for one person none of this runs. Loaded after app.js, before ai.js. */
"use strict";

const T = { files: [], skipped: 0, jobs: [], mine: false, q: "", pulse: null, timer: null, largest: 0, told: null };
const teamAdmin = () => !Auth.team() || !!Auth.user()?.admin;      // LENS for one person: everything is theirs
const teamSize = (b) => (b >= 1 << 30 ? `${(b / (1 << 30)).toFixed(1)} GB` : b >= 1 << 20 ? `${Math.round(b / (1 << 20))} MB` : `${Math.max(1, Math.round(b / 1024))} KB`);
const teamWait = (ms) => new Promise((ok) => setTimeout(ok, ms));

/* ------------------------------------------------------------------ choosing the logs */
/* of a folder's files, those LENS reads: the same rule as lens/parser.py folder_log */
const TEAM_LOGS = ["system", "application", "microsoft-windows-storage-storport/operational", "microsoft-windows-storage-storport/health",
  "microsoft-windows-partition/diagnostic"];
function teamFolderLog(name) {
  const s = name.replace(/\.[^.]*$/, "").toLowerCase();
  if (s.includes("%4")) return TEAM_LOGS.includes(s.replaceAll("%4", "/"));
  if (s.includes("storport") || s.startsWith("partition") || /partition[-_]diagnostic/.test(s)) return true;
  if (s.startsWith("microsoft-")) return false;
  return /(^|[^a-z])(system|application)/.test(s);
}
const teamIsLog = (name) => /\.(evtx|xml)$/i.test(name);
function teamAdd(files, folder) {
  let skipped = 0;
  for (const f of files) {
    if (!teamIsLog(f.name)) { if (!folder) showErr(`${f.name} is not an event log: LENS reads .evtx and .xml files.`); continue; }
    if (folder && !teamFolderLog(f.name)) { skipped++; continue; }
    if (!T.files.some((x) => x.name === f.name && x.size === f.size && x.lastModified === f.lastModified)) T.files.push(f);
  }
  T.skipped += skipped;
  if (folder && !T.files.length) showErr(`No System, Application or Storport log in the folder${skipped ? ` (${skipped} other logs)` : ""}.`);
  teamDrawFiles();
}
function teamDropHtml() {
  return '<div class="dropzone team-drop" id="teamDrop" tabindex="0" role="button" aria-label="Choose the log files"></div><input type="file" id="teamFiles" multiple accept=".evtx,.xml" hidden><input type="file" id="teamFolder" webkitdirectory multiple hidden>';
}
function teamDrawFiles() {
  const box = $("#teamDrop"); if (!box) return;
  const all = T.files.reduce((n, f) => n + f.size, 0);
  box.classList.toggle("has", !!T.files.length);
  box.innerHTML = !T.files.length ? `<div class="team-hi">${ICON.folder}<div><b>Drop a claim's log folder or .evtx files here</b><span class="muted small">LENS keeps them with the case, on the PC that runs it. Everybody on the team can open the case.</span></div></div>`
    : `<ul class="team-files">${T.files.map((f, i) => `<li><span class="mono" title="${esc(f.webkitRelativePath || f.name)}">${esc(f.name)}</span><span class="muted small">${teamSize(f.size)}</span><button class="icon-btn" data-rm="${i}" title="Leave this one out" aria-label="Leave out ${esc(f.name)}">${ICON.x}</button></li>`).join("")}</ul>
      <div class="muted small">${T.files.length} log${T.files.length === 1 ? "" : "s"} · ${teamSize(all)}${T.skipped ? ` · ${T.skipped} other logs in the folder are not needed` : ""} <button class="lnk" data-rm="all">Clear</button></div>`;
}
/* a dropped folder is walked here: the browser hands over an entry, not its files */
async function teamDropped(items) {
  const read = (d) => new Promise((ok, no) => d.readEntries(ok, no)), out = [], loose = [];
  const walk = async (e) => {
    if (e.isFile) return out.push(await new Promise((ok, no) => e.file(ok, no)));
    const r = e.createReader();
    for (let list = await read(r); list.length; list = await read(r)) for (const x of list) await walk(x);
  };
  for (const e of items) { if (e.isDirectory) await walk(e); else loose.push(await new Promise((ok, no) => e.file(ok, no))); }
  if (out.length || items.some((e) => e.isDirectory)) teamAdd(out, true);
  if (loose.length) teamAdd(loose, false);
}
function teamWireHome() {
  const box = $("#teamDrop"); if (!box) return;
  teamDrawFiles();
  const on = (id, folder) => ($(id).onchange = (e) => { showErr(""); teamAdd([...e.target.files], folder); e.target.value = ""; });
  on("#teamFiles", false); on("#teamFolder", true);
  box.onclick = (e) => {
    const rm = e.target.closest("[data-rm]");
    if (rm) {
      if (rm.dataset.rm === "all") T.files = []; else T.files.splice(+rm.dataset.rm, 1);
      if (!T.files.length) T.skipped = 0;
      return teamDrawFiles();
    }
    if (!T.files.length) $("#teamFiles").click();
  };
  box.onkeydown = (e) => { if ((e.key === "Enter" || e.key === " ") && e.target === box) { e.preventDefault(); $("#teamFiles").click(); } };
  box.ondragover = (e) => { e.preventDefault(); box.classList.add("over"); };
  box.ondragleave = () => box.classList.remove("over");
  box.ondrop = (e) => {
    e.preventDefault(); box.classList.remove("over"); showErr("");
    if (box.classList.contains("off")) return;
    const items = [...e.dataTransfer.items].map((x) => x.webkitGetAsEntry?.()).filter(Boolean);      // before the first await: gone after it
    if (items.length) teamDropped(items).catch((er) => showErr(`These files could not be read: ${er.message}`)); else teamAdd([...e.dataTransfer.files], false);
  };
}
const teamPick = (kind) => $(kind === "folder" ? "#teamFolder" : "#teamFiles").click();

/* ------------------------------------------------------------------ sending and analysing */
/* what the server would refuse after the upload is said before it */
async function teamLooksRight(f) {
  const b = new Uint8Array(await f.slice(0, 64).arrayBuffer());
  if (/\.evtx$/i.test(f.name)) return String.fromCharCode(...b.slice(0, 7)) === "ElfFile";
  return String.fromCharCode(...b.filter((x) => x)).replace(/^(\u00ef\u00bb\u00bf|\u00ff\u00fe|\u00fe\u00ff)/, "").trimStart().startsWith("<");
}
function teamSend(url, file, on, abort) {
  return new Promise((ok, no) => {
    const x = new XMLHttpRequest();
    abort.now = () => { x.abort(); };
    x.open("POST", url);
    x.setRequestHeader("Content-Type", "application/octet-stream");
    x.upload.onprogress = (e) => on(e.loaded);
    x.onload = () => {
      let j = {}; try { j = JSON.parse(x.responseText); } catch { /* not LENS's answer */ }
      if (x.status === 200) return ok(j);
      if (x.status === 401) location.reload();
      no(new Error(j.error || `The upload failed (${x.status})`));
    };
    x.onerror = () => no(new Error("The connection to LENS broke during the upload. Try again."));
    x.onabort = () => no(Object.assign(new Error("Stopped"), { stopped: true }));
    x.send(file);
  });
}
/* an analysis to its end; on(state) on the way. A broken line is tried again: the analysis goes on without the page */
async function teamFollow(job, on = () => {}, every = () => 600) {
  for (let lost = 0; ;) {
    try {
      const s = await api(`/api/progress/${encodeURIComponent(job)}`);
      lost = 0;
      if (s.step === "done") return s;
      if (s.step === "stopped") throw Object.assign(new Error("Analysis stopped"), { stopped: true });
      if (s.step === "error") throw Object.assign(new Error(s.error), { final: true });
      on(s);
    } catch (e) {
      if (e.final || e.stopped || e.status || ++lost > 40) throw e;
      on({ step: "lost" });
    }
    await teamWait(every());
  }
}
async function teamAnalyze(demo) {
  if (S.busy) return toast("The logs are still being sent");
  showErr("");
  const files = [...T.files], total = files.reduce((n, f) => n + f.size, 0);
  if (!demo && !files.length) return showErr("Choose at least one .evtx file or a folder.");
  if (!demo && T.largest && total > T.largest) return showErr(`These logs are ${teamSize(total)}: LENS takes ${teamSize(T.largest)} at a time.`);
  const job = aiJob(), upload = aiJob(), abort = { now: null, asked: false }, body = { job, upload, settings: readSettings(), name: demo ? "" : $("#caseName").value.trim() };
  S.busy = true;
  const view = progressView(job, { stop: () => { abort.asked = true; abort.now?.(); } });
  try {
    if (!demo) {
      body.files = [];
      let sent = 0;
      for (const [i, f] of files.entries()) {
        const at = (n) => view.set({ step: "upload", file: f.name, i, n: files.length, sent: sent + n, total, frac: (sent + n) / total });
        at(0);
        if (!(await teamLooksRight(f))) throw new Error(`${f.name} is not an event log${/\.xml$/i.test(f.name) ? " exported as XML" : " (.evtx)"}.`);
        if (abort.asked) throw Object.assign(new Error("Stopped"), { stopped: true });
        body.files.push((await teamSend(`/api/upload/${upload}/${i}?name=${encodeURIComponent(f.name)}`, f, at, abort)).name);
        sent += f.size;
      }
      abort.now = null;
      if (abort.asked) throw Object.assign(new Error("Stopped"), { stopped: true });
    }
    await api(demo ? "/api/demo" : "/api/analyze", { method: "POST", body: JSON.stringify(body) });
    if (!demo) { T.files = []; T.skipped = 0; }
    S.busy = false;                    // sent: the next one can be chosen while this one is analysed
    teamPulse();
    await teamShow(job, view, body.name || (demo ? "Demo case" : "The case"));
  } catch (e) {
    S.busy = false;
    view.close();
    if (e.stopped) toast("Analysis stopped"); else if ($("#err")) showErr(e.message); else toast(e.message);
  }
}
/* the progress until the case is there; then the case, when the person is still looking at it */
async function teamShow(job, view, name) {
  T.seen = T.seen || new Set(); T.seen.add(job);
  try {
    const end = await teamFollow(job, view.set, () => (view.over() ? 250 : view.open() ? 600 : 3000));
    if (await view.done()) { await openCase(end.case); view.close(); } else { loadCases(); toast(`${name} is ready: it is in Recent cases`); }
  } finally { T.seen.delete(job); teamPulse(); }
}
/* an analysis under way, clicked in the list */
async function teamOpenJob(j) {
  renderHome();
  const view = progressView(j.job, {});
  try { await teamShow(j.job, view, j.name || "The case"); }
  catch (e) { view.close(); if (e.stopped) toast("Analysis stopped"); else showErr(e.message); }
}

/* ------------------------------------------------------------------ the list of cases */
const teamMineOf = (c) => c.owner?.user === Auth.user()?.user;
const teamMayDelete = (c) => !Auth.team() || teamAdmin() || teamMineOf(c);
function teamCases(list) {
  const q = T.q.trim().toLowerCase();
  return list.filter((c) => (!T.mine || teamMineOf(c)) && (!q || `${c.name} ${c.id} ${c.computer || ""} ${c.owner?.name || ""}`.toLowerCase().includes(q)));
}
const TEAM_STEP = { queued: "waiting for its turn", start: "starting", read: "reading the logs", merge: "reading the logs", save: "saving" };
function teamSideHtml(all) {
  return `<div class="side-t2"><div class="seg mini" id="teamMine">${[[false, "Everyone"], [true, "Mine"]].map(([k, l]) => `<button data-mine="${k}" class="${T.mine === k ? "on" : ""}">${l}</button>`).join("")}</div>
      ${all.length > 12 || T.q ? `<input type="search" id="teamQ" placeholder="Find a case" aria-label="Find a case" value="${esc(T.q)}" autocomplete="off">` : ""}</div>
    ${T.jobs.map((j) => `<div class="case-item job" data-job="${esc(j.job)}"><div class="t">${esc(j.name || "New case")}</div><div class="m"><i class="spin ai-sp"></i><span>${esc(TEAM_STEP[j.step] || "analysing")}</span></div></div>`).join("")}`;
}
function teamWireSide(el) {
  $$("[data-mine]", el).forEach((b) => (b.onclick = () => { T.mine = b.dataset.mine === "true"; store.set("mine", T.mine); drawCases(); }));
  const q = $("#teamQ", el);
  if (q) q.oninput = debounce(() => { T.q = q.value; const at = q.selectionStart; drawCases(); const n = $("#teamQ"); n?.focus(); n?.setSelectionRange(at, at); }, 150);
  $$("[data-job]", el).forEach((n) => (n.onclick = () => teamOpenJob(T.jobs.find((j) => j.job === n.dataset.job))));
}

/* ------------------------------------------------------------------ the pulse */
const teamTyping = () => { const a = document.activeElement; return !!$("#cnForm") || !!a && ($("#drawer").contains(a) || $("#dlg").contains(a)) && /^(INPUT|TEXTAREA|SELECT)$/.test(a.tagName); };
async function teamPulse() {
  if (!Auth.team() || !Auth.user()) return;
  clearTimeout(T.timer);
  if (document.hidden) return;                                     // asked again when the page is looked at
  const cid = S.c?.id || "";
  try {
    const p = await api(`/api/pulse${cid ? `?case=${encodeURIComponent(cid)}` : ""}`), was = T.pulse || p;
    T.largest = p.largest;
    if (Auth.user().admin !== p.admin) Auth.user().admin = p.admin;
    const jobs = JSON.stringify(p.jobs) !== JSON.stringify(T.jobs);
    T.jobs = p.jobs;
    if (p.version !== was.version) toast("LENS was updated: reload this page");
    if (p.cases !== was.cases || jobs) await loadCases();
    if (cid && S.c?.id === cid && !S.busy && !AGAIN.has(cid)) {      // (analysed again from here: this page opens the new result itself)
      const same = T.told?.id === cid;
      if (p.case == null) { toast("This case was deleted"); T.told = null; renderHome(); }
      else if (!same) T.told = { id: cid, case: p.case, model: p.model };
      else if ((p.case !== T.told.case || p.model !== T.told.model) && !teamTyping() && !aiAnyBusy()) {
        T.told = { id: cid, case: p.case, model: p.model };
        await teamCaught(cid);
      }
    }
    if (p.learned !== was.learned && aiOpen() && AI.view === "learn" && !teamTyping()) decRefresh();      // nothing else shows it
    T.pulse = p;
  } catch (e) { if (e.status) T.pulse = null; /* LENS is away for a moment: asked again */ }
  T.timer = setTimeout(teamPulse, T.jobs.length ? 4000 : 12000);
}
/* what had been said of a case before the page reads it: an answer that comes while it opens, or a moment later, is news at the next pulse */
async function teamMark(id) {
  T.told = null;
  if (!Auth.team()) return;
  DEC.p = DEC.view = S.brief = null; OVS.ask = true;              // the same case opened again: what the page has of it is from before
  try { const p = await api(`/api/pulse?case=${encodeURIComponent(id)}`); T.told = { id, case: p.case, model: p.model }; }
  catch { /* the next pulse says how it stands */ }
}
/* somebody did something with the case that is open: analysed it again, or answered, or the model learned */
async function teamCaught(cid) {
  const now = S.cases.find((c) => c.id === cid);
  if (now && now.generated !== S.c.generated) {
    const c = upgrade(await api(`/api/cases/${encodeURIComponent(cid)}`));
    if (S.c?.id !== cid) return;
    S.c = c; DEC.p = null; S.brief = null; closeDrawer(); renderCase();
    return toast("This case was analysed again: this is the new result");
  }
  if (DEC.for === cid && (DEC.p || DEC.view)) {                    // not read yet: read when it is opened
    const had = JSON.stringify(DEC.view);
    await decLoad(true).catch(() => { /* asked again when it is opened */ });
    if (JSON.stringify(DEC.view) !== had) decRedraw();
  }
  briefAgain();                                                   // (the AI's bullets with it)
}
document.addEventListener("visibilitychange", () => { if (!document.hidden) teamPulse(); });

/* where a question to the AI stands in the line: beside every clock that runs meanwhile */
setInterval(async () => {
  const b = Auth.team() && aiAnyBusy();
  if (!b || document.hidden || b.task === "test") return;
  try {
    const p = await api(`/api/ai/progress/${encodeURIComponent(b.job)}`);
    $$(".ai-place").forEach((x) => (x.textContent = teamPlace(p.place)));
  } catch { /* answered meanwhile */ }
}, 1500);
const teamPlace = (n) => (n > 1 ? `${n - 1} question${n === 2 ? "" : "s"} of colleagues before it · ` : n === 1 ? "next in line · " : "");

/* ------------------------------------------------------------------ the people who may sign in */
async function openTeam() {
  const d = $("#dlg"), me = Auth.user(), admin = teamAdmin();
  let rows = [], sure = null;
  const err = (m) => { const e = $("#tmErr"); e.textContent = m || ""; e.style.display = m ? "block" : "none"; };
  const draw = () => {
    $("#tmList").innerHTML = rows.map((x) => {
      const self = x.user.toLowerCase() === me.user.toLowerCase();
      return `<div class="tm-r"><div class="tm-n"><b>${esc(x.name || x.user)}</b><span class="muted small">${esc([x.name && x.user, admin && (x.last ? `last sign-in ${aiWhen(x.last)}` : "not signed in yet")].filter(Boolean).join(" · "))}</span></div>
        ${x.admin ? '<span class="chip info">Admin</span>' : ""}
        ${admin && !self ? `<button class="lnk" data-adm="${esc(x.user)}" data-to="${x.admin ? "" : "1"}">${x.admin ? "No admin any more" : "Make admin"}</button><button class="lnk bad" data-out="${esc(x.user)}">${sure === x.user ? "Really remove?" : "Remove"}</button>` : ""}</div>`;
    }).join("");
  };
  const ask = async (path, o) => { err(""); try { rows = await api(path, o); draw(); return true; } catch (e) { err(e.message); return false; } };
  d.innerHTML = `<div class="dlg-h"><h2>Team</h2><span class="muted small">Who may sign in to this LENS</span><button class="icon-btn" id="tmX" aria-label="Close">${ICON.x}</button></div>
    <div class="dlg-b"><div id="tmList" class="tm scrl"><div class="loading"><div class="spin"></div></div></div>
      ${admin ? `<form class="row tm-add" id="tmAdd"><input type="text" id="tmUser" placeholder="SECDS username" aria-label="SECDS username" autocomplete="off" spellcheck="false" autocapitalize="off"><button class="btn primary" type="submit">Add</button></form>
        <div class="muted small">They sign in with their own SECDS password, checked by Samsung Jira. Everybody can analyse, open every case and answer for the model. An admin also deletes other people's cases, looks after the AI connection and the model, and keeps this list.</div>
        <div id="tmAt" class="tm-at"></div>` : `<div class="muted small">An admin adds and removes people.</div>`}
      <div class="err" id="tmErr"></div></div>`;
  d.setAttribute("aria-label", "Team");
  d.classList.add("open"); $("#dlgBack").classList.add("open"); layer(d, true);
  $("#tmX").onclick = closeExport; $("#tmX").focus();
  $("#tmAdd")?.addEventListener("submit", async (e) => { e.preventDefault(); const i = $("#tmUser"); if (await ask("/api/team", { method: "POST", body: JSON.stringify({ user: i.value.trim() }) })) { i.value = ""; i.focus(); } });
  $("#tmList").onclick = (e) => {
    const a = e.target.closest("[data-adm]"), o = e.target.closest("[data-out]");
    if (a) return ask("/api/team", { method: "POST", body: JSON.stringify({ user: a.dataset.adm, admin: !!a.dataset.to }) });
    if (o && sure !== o.dataset.out) { sure = o.dataset.out; return draw(); }
    if (o) { sure = null; return ask(`/api/team/${encodeURIComponent(o.dataset.out)}`, { method: "DELETE" }); }
  };
  await ask("/api/team");
  if (!admin) return;
  const at = await api("/api/team/address").catch(() => null), box = $("#tmAt");      // (the dialog may be closed by now)
  if (!at?.links?.length || !box) return;
  const [first, ...more] = at.links;
  box.innerHTML = `<div class="row"><span>They open</span><b class="mono">${esc(first)}</b><button class="lnk" id="tmCopy">Copy</button></div>
    <div class="muted small">${more.length ? `Also: ${more.map(esc).join(", ")}. ` : ""}${at.fingerprint ? `Their browser warns about LENS's certificate until they run trust-certificate.cmd once: it is in the folder host\\for-the-team on the PC LENS runs on. Its fingerprint is <span class="mono">${esc(at.fingerprint)}</span>` : ""}</div>`;
  $("#tmCopy").onclick = () => aiCopy(first, "Address copied");
}
