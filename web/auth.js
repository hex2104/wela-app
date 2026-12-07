/* LENS sign-in. A demo of how access will work: there is no account server yet. Any Samsung email (name@samsung.com)
   with a password signs in; Create account asks for a name and a strong password. Only the name and email are kept, in
   this browser, so the app can greet its user - a password is never stored. */
"use strict";

const Auth = (() => {
  const SESSION = "lens.user", ACCOUNTS = "lens.accounts";
  const EMAIL = /^[a-z0-9._%+'-]+@samsung\.com$/i;
  const RULES = [["8+ characters", (p) => p.length >= 8], ["Upper & lower case", (p) => /[a-z]/.test(p) && /[A-Z]/.test(p)],
    ["A number", (p) => /\d/.test(p)], ["A symbol", (p) => /[^A-Za-z0-9]/.test(p)]];
  const h = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const read = (st, k) => { try { return JSON.parse(st.getItem(k)); } catch { return null; } };
  const write = (st, k, v) => { try { st.setItem(k, JSON.stringify(v)); } catch { /* private mode: this visit only */ } };
  const accounts = () => read(localStorage, ACCOUNTS) || {};
  /* "hitesh.kumar@samsung.com" -> "Hitesh Kumar", for an email with no account made here */
  const nameOf = (email) => email.split("@")[0].split(/[._-]+/).filter(Boolean).map((w) => w[0].toUpperCase() + w.slice(1).toLowerCase()).join(" ") || email;
  const initials = (name) => name.split(/\s+/).filter(Boolean).slice(0, 2).map((w) => w[0].toUpperCase()).join("") || "?";
  const LOGO = `<svg viewBox="0 0 32 32" class="logo" aria-hidden="true"><defs><linearGradient id="authTile" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#5c6ad0"/><stop offset="1" stop-color="#187682"/></linearGradient></defs><rect width="32" height="32" rx="8" fill="url(#authTile)"/><circle cx="13.5" cy="13.5" r="7.5"/><path class="h" d="M19 19l6 6"/><path class="p" d="M8.6 14h2.3l1.5-3.4 2.4 6.4 1.5-3h1.3"/></svg>`;
  const TICK = '<svg viewBox="0 0 24 24"><path d="m5 12.5 4.5 4.5L19 7.5"/></svg>';

  function user() { return read(sessionStorage, SESSION) || read(localStorage, SESSION); }

  /* the signed-in user in the top bar: initials, and a menu with their name, email and Sign out */
  function mount(u) {
    document.body.classList.remove("out");
    const box = document.querySelector(".top-actions");
    if (!box || document.getElementById("userMenu")) return;
    box.insertAdjacentHTML("beforeend", `<div class="menu" id="userMenu">
      <button class="avatar" title="${h(u.name)}" aria-label="Account">${h(initials(u.name))}</button>
      <div class="menu-pop um"><div class="um-h"><b>${h(u.name)}</b><span>${h(u.email)}</span></div>
        <a id="signOut"><svg viewBox="0 0 24 24"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9"/></svg>Sign out</a></div></div>`);
    const menu = document.getElementById("userMenu");
    menu.querySelector(".avatar").onclick = (e) => {
      e.stopPropagation();
      if (menu.classList.toggle("open")) document.addEventListener("click", () => menu.classList.remove("open"), { once: true });
    };
    document.getElementById("signOut").onclick = signOut;
  }

  function signOut() {
    try { sessionStorage.removeItem(SESSION); localStorage.removeItem(SESSION); } catch { /* ignore */ }
    location.reload();   // back to the sign-in page, with nothing of the last user's case left on screen
  }

  /* the sign-in page, until someone signs in; then start(user, "in" | "up") opens the app */
  function show(start) {
    document.body.classList.add("out");
    let mode = "in";
    const sec = document.createElement("section");
    sec.className = "auth"; sec.id = "auth";
    sec.innerHTML = `
      <div class="card auth-card">
        <div class="auth-brand">${LOGO}<div><h1>LENS</h1><div class="muted">Log Event Navigation System</div></div></div>
        <div class="seg auth-seg" role="tablist"><button type="button" data-m="in" class="on" role="tab">Sign in</button><button type="button" data-m="up" role="tab">Create account</button></div>
        <form id="authForm" novalidate>
          <label class="fld" data-only="up">Full name<input type="text" id="auName" autocomplete="name" placeholder="Your name"></label>
          <label class="fld">Samsung email<input type="email" id="auEmail" autocomplete="username" placeholder="name@samsung.com" spellcheck="false"></label>
          <label class="fld">Password<span class="pw"><input type="password" id="auPw" autocomplete="current-password" placeholder="Password"><button type="button" class="pw-eye" id="auEye">Show</button></span></label>
          <ul class="rules" data-only="up">${RULES.map(([t]) => `<li><i>${TICK}</i>${t}</li>`).join("")}</ul>
          <label class="fld" data-only="up">Confirm password<input type="password" id="auPw2" autocomplete="new-password" placeholder="Type it again"></label>
          <label class="keep" data-only="in"><input type="checkbox" id="auKeep" checked> Keep me signed in</label>
          <div class="err" id="auErr" role="alert"></div>
          <button class="btn primary block" type="submit" id="auGo">Sign in</button>
        </form>
        <div class="auth-alt" id="auAlt"></div>
      </div>
      <div class="auth-note">Demo sign-in · no account server is connected yet; accounts stay in this browser</div>
      <footer class="foot">© 2026 NVMe Enabling</footer>`;
    document.body.appendChild(sec);
    const $a = (id) => sec.querySelector("#" + id);
    const email = $a("auEmail"), pw = $a("auPw"), pw2 = $a("auPw2"), name = $a("auName"), go = $a("auGo"), err = $a("auErr");

    const say = (msg, el) => {
      err.textContent = msg || ""; err.style.display = msg ? "block" : "none";
      sec.querySelectorAll(".bad").forEach((x) => x.classList.remove("bad"));
      if (el) { el.classList.add("bad"); el.focus(); }
    };
    const rules = () => sec.querySelectorAll(".rules li").forEach((li, i) => li.classList.toggle("ok", RULES[i][1](pw.value)));
    const setMode = (m) => {
      mode = m;
      sec.querySelectorAll(".auth-seg button").forEach((b) => b.classList.toggle("on", b.dataset.m === m));
      sec.querySelectorAll("[data-only]").forEach((x) => (x.hidden = x.dataset.only !== m));
      pw.autocomplete = m === "up" ? "new-password" : "current-password";
      go.textContent = m === "up" ? "Create account" : "Sign in";
      $a("auAlt").innerHTML = m === "up" ? 'Already have an account? <a data-m="in">Sign in</a>' : 'New to LENS? <a data-m="up">Create an account</a>';
      say(""); rules();
      (m === "up" && !name.value ? name : email.value ? pw : email).focus();
    };
    sec.addEventListener("click", (e) => { const m = e.target.closest("[data-m]"); if (m) setMode(m.dataset.m); });
    $a("auEye").onclick = () => {
      const showIt = pw.type === "password";
      [pw, pw2].forEach((x) => (x.type = showIt ? "text" : "password"));
      $a("auEye").textContent = showIt ? "Hide" : "Show";
    };
    pw.addEventListener("input", rules);
    sec.querySelectorAll("input").forEach((x) => x.addEventListener("input", () => x.classList.remove("bad")));

    $a("authForm").onsubmit = async (e) => {
      e.preventDefault();
      const em = email.value.trim().toLowerCase(), nm = name.value.trim().replace(/\s+/g, " ");
      if (mode === "up" && nm.length < 2) return say("Enter your name.", name);
      if (!em) return say("Enter your Samsung email.", email);
      if (!EMAIL.test(em)) return say("Use your Samsung email address: name@samsung.com", email);
      if (!pw.value) return say("Enter your password.", pw);
      if (mode === "up") {
        const miss = RULES.filter(([, ok]) => !ok(pw.value)).map(([t]) => t.toLowerCase());
        if (miss.length) return say(`Choose a stronger password: ${miss.join(", ")}.`, pw);
        if (pw.value !== pw2.value) return say("The two passwords do not match.", pw2);
        if (accounts()[em]) return say("An account with this email already exists. Sign in instead.", email);
      }
      say(""); go.disabled = true; go.innerHTML = `<span class="spin sm"></span>${mode === "up" ? "Creating account" : "Signing in"}`;
      await new Promise((ok) => setTimeout(ok, 450));
      if (mode === "up") write(localStorage, ACCOUNTS, { ...accounts(), [em]: { name: nm, created: new Date().toISOString() } });
      const u = { name: accounts()[em]?.name || nameOf(em), email: em, at: new Date().toISOString() };
      const keep = mode === "up" || $a("auKeep").checked;
      write(keep ? localStorage : sessionStorage, SESSION, u);
      sec.remove(); mount(u); start(u, mode);
    };
    setMode("in");
  }

  /* signed in already: straight to the app; otherwise the sign-in page first */
  function gate(start) {
    const u = user();
    if (u?.email && EMAIL.test(u.email)) { mount(u); start(u, null); } else show(start);
  }

  return { gate, user, signOut };
})();
