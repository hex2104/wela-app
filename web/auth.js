/* LENS sign-in: the SECDS username and password, checked by Samsung Jira through LENS's server on this PC (lens/auth.py).
   LENS keeps no accounts and never stores the password: the server asks Jira once and keeps a 12-hour session in an
   HttpOnly cookie, which no script here can read. When Jira cannot be reached, nobody gets in. */
"use strict";

const Auth = (() => {
  let me = null, jira = "ssirjirasw.samsungds.net";
  const h = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const initials = (name) => name.split(/[\s._-]+/).filter(Boolean).slice(0, 2).map((w) => w[0].toUpperCase()).join("") || "?";
  const LOGO = `<svg viewBox="0 0 32 32" class="logo" aria-hidden="true"><defs><linearGradient id="authTile" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#5c6ad0"/><stop offset="1" stop-color="#187682"/></linearGradient></defs><rect width="32" height="32" rx="8" fill="url(#authTile)"/><circle cx="13.5" cy="13.5" r="7.5"/><path class="h" d="M19 19l6 6"/><path class="p" d="M8.6 14h2.3l1.5-3.4 2.4 6.4 1.5-3h1.3"/></svg>`;
  const post = (path, body) => fetch(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body || {}) });

  function user() { return me; }

  /* the signed-in person in the top bar: initials, and a menu with their name, username and Sign out */
  function mount(u) {
    document.body.classList.remove("out");
    const box = document.querySelector(".top-actions");
    if (!box || document.getElementById("userMenu")) return;
    box.insertAdjacentHTML("beforeend", `<div class="menu" id="userMenu">
      <button class="avatar" title="${h(u.name)}" aria-label="Account">${h(initials(u.name || u.user))}</button>
      <div class="menu-pop um"><div class="um-h"><b>${h(u.name)}</b><span>${h(u.email || u.user)}</span></div>
        <a id="signOut"><svg viewBox="0 0 24 24"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9"/></svg>Sign out</a></div></div>`);
    const menu = document.getElementById("userMenu");
    menu.querySelector(".avatar").onclick = (e) => {
      e.stopPropagation();
      if (menu.classList.toggle("open")) document.addEventListener("click", () => menu.classList.remove("open"), { once: true });
    };
    document.getElementById("signOut").onclick = signOut;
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
        const r = await post("/api/auth/login", { username: u, password: pw.value, keep: $a("auKeep").checked });
        const j = await r.json().catch(() => ({}));
        if (!r.ok) throw Object.assign(new Error(j.error || `Sign-in failed (${r.status})`), { field: r.status === 401 && /wrong/i.test(j.error || "") });
        pw.value = "";
        me = j.user; sec.remove(); mount(me); start(me, "in");
      } catch (ex) {
        say(ex.message === "Failed to fetch" ? "LENS is not running on this PC: start it again." : ex.message, ex.field ? pw : null);
        if (ex.field) pw.select();
      } finally {
        if (go.isConnected) { go.disabled = false; go.textContent = "Sign in"; }
      }
    };
    (name.value ? pw : name).focus();
  }

  /* signed in already (a session that has not run out): straight to the app; otherwise the sign-in page first */
  async function gate(start) {
    let r = null;
    try { r = await (await fetch("/api/auth/me")).json(); } catch { /* LENS not answering: the page says so on sign-in */ }
    if (r?.jira) jira = r.jira;
    if (r?.user) { me = r.user; mount(me); start(me, null); } else show(start);
  }

  return { gate, user, signOut };
})();
