/* LENS sign-in: the SECDS username and password, checked by Samsung Jira through LENS's server (lens/auth.py). LENS keeps no accounts and never stores the password: the server asks Jira once and keeps a 12-hour
   session in an HttpOnly cookie, which no script here can read. When Jira cannot be reached, nobody gets in. */
"use strict";

const Auth = (() => {
  let me = null, jira = "ssirjirasw.samsungds.net", many = false, no = "";
  const here = /^(127\.0\.0\.1|localhost|\[::1\])$/.test(location.hostname);      // LENS runs on this PC
  const h = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const initials = (name) => name.split(/[\s._-]+/).filter(Boolean).slice(0, 2).map((w) => w[0].toUpperCase()).join("") || "?";
  const LOGO = `<svg viewBox="0 0 32 32" class="logo" aria-hidden="true"><defs><linearGradient id="authTile" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#5c6ad0"/><stop offset="1" stop-color="#187682"/></linearGradient></defs><rect width="32" height="32" rx="8" fill="url(#authTile)"/><circle cx="13.5" cy="13.5" r="7.5"/><path class="h" d="M19 19l6 6"/><path class="p" d="M8.6 14h2.3l1.5-3.4 2.4 6.4 1.5-3h1.3"/></svg>`;
  const post = (path, body) => fetch(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body || {}) });

  /* The username and password, sealed for LENS's server alone (lens/seal.py): encrypted here with the server's public
     key and a one-time code, so the request (and the browser's developer tools, Network > Payload) shows only ciphertext. */
  async function sealed(u, p) {
    if (!window.crypto?.subtle) throw new Error(`Open LENS at http://127.0.0.1:${location.port || 8765} to sign in.`);
    const r = await fetch("/api/auth/key");
    if (!r.ok) throw new Error(`LENS could not start the sign-in (${r.status}): reload the page.`);
    const o = await r.json();
    const key = await crypto.subtle.importKey("jwk", o.key, { name: "RSA-OAEP", hash: "SHA-256" }, false, ["encrypt"]);
    const data = new TextEncoder().encode(JSON.stringify({ u, p, n: o.nonce }));
    const out = [];
    for (let i = 0; i < data.length; i += o.max) {
      const c = new Uint8Array(await crypto.subtle.encrypt({ name: "RSA-OAEP" }, key, data.subarray(i, i + o.max)));
      let s = "";
      c.forEach((b) => { s += String.fromCharCode(b); });
      out.push(btoa(s));
    }
    data.fill(0);
    return out;
  }

  function user() { return me; }
  const team = () => many;      // LENS serves a team (lens/teamserver.py): web/team.js

  /* the signed-in person in the top bar: initials, and a menu with their name, username and Sign out */
  function mount(u) {
    document.body.classList.remove("out");
    const box = document.querySelector(".top-actions");
    if (!box || document.getElementById("userMenu")) return;
    box.insertAdjacentHTML("beforeend", `<div class="menu" id="userMenu">
      <button class="avatar" title="${h(u.name)}" aria-label="Account">${h(initials(u.name || u.user))}</button>
      <div class="menu-pop um"><div class="um-h"><b>${h(u.name)}</b><span>${h(u.email || u.user)}</span></div>
        ${many ? '<a id="teamOpen"><svg viewBox="0 0 24 24"><circle cx="9" cy="8" r="3.5"/><path d="M2.5 20a6.5 6.5 0 0 1 13 0M16 5.2a3.5 3.5 0 0 1 0 5.6M18.5 14.6A6.5 6.5 0 0 1 21.5 20"/></svg>Team</a>' : ""}
        <a id="signOut"><svg viewBox="0 0 24 24"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9"/></svg>Sign out</a>
        <div class="um-a" id="umAbout" hidden></div></div></div>`);
    const menu = document.getElementById("userMenu");
    menu.querySelector(".avatar").onclick = (e) => {
      e.stopPropagation();
      if (menu.classList.toggle("open")) document.addEventListener("click", () => menu.classList.remove("open"), { once: true });
    };
    document.getElementById("signOut").onclick = signOut;
    const t = document.getElementById("teamOpen"); if (t) t.onclick = () => openTeam();
    about(document.getElementById("umAbout"));
  }

  /* which LENS this is (lens/build.py): the build is its commit on GitHub, the date that of the latest update in it */
  async function about(box) {
    box.onclick = (e) => e.stopPropagation();      // to mark and copy it; the menu stays open
    try {
      const a = await (await fetch("/api/about")).json(), d = new Date(a.date);
      if (!a.version) return;
      const when = a.date && !isNaN(d) ? d.toLocaleString("en-GB", { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" }) : "";
      box.innerHTML = `<span>LENS ${h(a.version)}${a.build ? ` · build <b>${h(a.build)}</b>` : ""}</span>${when ? `<span>Latest update ${h(when)}</span>` : ""}`;
      box.hidden = false;
    } catch { /* LENS does not answer: the menu is as it was */ }
  }

  async function signOut() {
    try { await post("/api/auth/logout"); } catch { /* the session ends anyway when it runs out */ }
    location.reload();   // back to the sign-in page, with nothing of the last person's case left on screen
  }

  /* the sign-in page, until Jira says yes; then start(user, "in") opens the app */
  function show(start) {
    document.body.classList.add("out");
    const sec = document.createElement("section");
    sec.className = "auth"; sec.id = "auth";
    sec.innerHTML = `
      <div class="card auth-card">
        <div class="auth-brand">${LOGO}<div><h1>LENS</h1><div class="muted">Log Event Navigation System</div></div></div>
        <form id="authForm" novalidate>
          <label class="fld">Username<input type="text" id="auUser" autocomplete="username" placeholder="Your SECDS username" spellcheck="false" autocapitalize="off"></label>
          <label class="fld">Password<span class="pw"><input type="password" id="auPw" autocomplete="current-password" placeholder="Password"><button type="button" class="pw-eye" id="auEye">Show</button></span></label>
          <label class="keep"><input type="checkbox" id="auKeep" checked> Keep me signed in for 12 hours</label>
          <div class="err" id="auErr" role="alert"></div>
          <button class="btn primary block" type="submit" id="auGo">Sign in</button>
        </form>
        <div class="auth-alt">Your SECDS account, checked with Samsung Jira (${h(jira)}).<br>No separate LENS account. LENS never stores your password.</div>
      </div>
      <footer class="foot">© 2026 NVMe Enabling</footer>`;
    document.body.appendChild(sec);
    const $a = (id) => sec.querySelector("#" + id);
    const name = $a("auUser"), pw = $a("auPw"), go = $a("auGo"), err = $a("auErr");
    const say = (msg, el) => {
      err.textContent = msg || ""; err.style.display = msg ? "block" : "none";
      sec.querySelectorAll(".bad").forEach((x) => x.classList.remove("bad"));
      if (el) { el.classList.add("bad"); el.focus(); }
    };
    $a("auEye").onclick = () => {
      const showIt = pw.type === "password";
      pw.type = showIt ? "text" : "password"; $a("auEye").textContent = showIt ? "Hide" : "Show";
    };
    sec.querySelectorAll("input").forEach((x) => x.addEventListener("input", () => x.classList.remove("bad")));
    $a("authForm").onsubmit = async (e) => {
      e.preventDefault();
      const u = name.value.trim();
      if (!u) return say("Enter your SECDS username.", name);
      if (!pw.value) return say("Enter your password.", pw);
      say(""); go.disabled = true; go.innerHTML = '<span class="spin sm"></span>Checking with Jira';
      try {
        const r = await post("/api/auth/login", { sealed: await sealed(u, pw.value), keep: $a("auKeep").checked });
        const j = await r.json().catch(() => ({}));
        if (!r.ok) throw Object.assign(new Error(j.error || `Sign-in failed (${r.status})`), { field: !!j.wrong });
        pw.value = "";
        me = j.user;
        if (many) await ask();      // and whether they are an admin
        sec.remove(); mount(me); start(me, "in");
      } catch (ex) {
        say(ex.message === "Failed to fetch" ? (here ? "LENS is not running on this PC: start it again." : `LENS does not answer at ${location.host}: the PC that runs it is off, or LENS was closed there.`) : ex.message, ex.field ? pw : null);
        if (ex.field) pw.select();
      } finally {
        if (go.isConnected) { go.disabled = false; go.textContent = "Sign in"; }
      }
    };
    if (no) say(no);
    (name.value ? pw : name).focus();
  }

  async function ask() {
    const r = await (await fetch("/api/auth/me")).json();
    many = !!r.team; no = r.error || "";
    if (r.jira) jira = r.jira;
    if (r.user) me = r.user;
    return r;
  }

  /* signed in already (a session that has not run out): straight to the app; otherwise the sign-in page first */
  async function gate(start) {
    let r = null;
    try { r = await ask(); } catch { /* LENS not answering: the page says so on sign-in */ }
    if (r?.user) { mount(me); start(me, null); } else show(start);
  }

  return { gate, user, team, signOut };
})();
