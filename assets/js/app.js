"use strict";
/* XTT Account — account information is stored for future sign-ins and synced
   through the PeerJS registry (like Paper Clash multiplayer) until a dedicated
   XTT account backend takes over. Passwords are salted + PBKDF2-hashed;
   plain passwords are never stored or sent. */

const $ = (s) => document.querySelector(s);
const USERS_KEY = "xttaccounts.users.v1";
const SESSION_KEY = "xttaccounts.session.v1";
const EXPORTED_KEY = "xttaccounts.exported.v1";
let justSignedUp = false;
const ITERATIONS = 120000;

let toastTimer = null;
function toast(msg) {
  const t = $("#toast");
  /* XUIDs never appear in UI copy — only in the ?xuid= URL. */
  t.textContent = String(msg).replace(/\s*·?\s*XUID\s+(?:xauth|XTT)-[A-Za-z0-9]{8,24}/gi, "")
    .replace(/\b(?:xauth|XTT)-[A-Za-z0-9]{8,24}\b/gi, ""); t.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { t.hidden = true; }, 2600);
}
function showError(id, msg) {
  const el = document.getElementById(id);
  el.textContent = msg || "";
  el.hidden = !msg;
}

/* ---------- storage ---------- */
const FOUNDER_EMAIL = "helloitsmilan_@xtt.one";
const normEmail = (e) => String(e || "").trim().toLowerCase();
const isFounder = (u) => Boolean(u) && normEmail(u.email) === FOUNDER_EMAIL;
const roleOf = (u) => isFounder(u) ? "founder" : "member";
/* XUID (XTT Unique User Identifier, xauth-…): generated once at signup,
   stored in the record, suffix stable forever. Legacy XTT-… values migrate
   to xauth-… with the same suffix. Legacy accounts derive a deterministic
   one (shared peer helper) which is then stored like any other. */
const normXuid = (x) => {
  const m = String(x || "").trim().match(/^(?:xauth|XTT)-([A-Za-z0-9]{8,24})$/i);
  return m ? "xauth-" + m[1].toUpperCase() : String(x || "").trim();
};
const xuidOf = (u) => (typeof xttXuidOf !== "undefined" ? xttXuidOf(u || {})
  : normXuid(u && u.xuid));
function newXuid() {
  const taken = new Set(Object.values(loadUsers()).map((u) => xuidOf(u)));
  for (;;) {
    const bytes = xttRandomBytes(12);
    const xuid = "xauth-" + Array.from(bytes, (b) => "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"[b % 36]).join("");
    if (!taken.has(xuid)) return xuid;
  }
}
function loadUsers() {
  let raw;
  try { raw = JSON.parse(localStorage.getItem(USERS_KEY)) || {}; } catch (e) { return {}; }
  /* Normalize legacy records: lowercase username keys + emails, derive role
     (an existing account on the official XTT email becomes Founder). */
  const users = {};
  for (const [key, u] of Object.entries(raw)) {
    if (!u || typeof u !== "object") continue;
    const username = String(u.username || key).trim().toLowerCase();
    users[username] = { ...u, username, email: normEmail(u.email), role: roleOf(u),
      xuid: xuidOf({ ...u, username }) };
  }
  return users;
}
/* Sign-in accepts username, "@username", or email — any case. Also looks in
   the registry cache, not just local users: an account synced from the
   registry exists even if this browser never saved it as a local user. */
function findLocalAccount(identifier) {
  const id = String(identifier || "").trim().toLowerCase();
  if (!id) return null;
  const asUser = id.startsWith("@") && !id.slice(1).includes("@") ? id.slice(1) : id;
  const users = loadUsers();
  if (users[asUser]) return { username: asUser, user: users[asUser] };
  if (id.includes("@")) {
    for (const [username, u] of Object.entries(users))
      if (normEmail(u.email) === id) return { username, user: u };
  }
  if (typeof peer !== "undefined" && peer && peer.registry) {
    const rec = Object.values(peer.registry).find((r) => r &&
      (r.username === asUser || (id.includes("@") && normEmail(r.email) === id)));
    if (rec) { cacheRecord(rec); return { username: rec.username, user: loadUsers()[rec.username] }; }
  }
  return null;
}
function saveUsers(users) { localStorage.setItem(USERS_KEY, JSON.stringify(users)); }
function currentUsername() {
  /* Sessions never expire by date/year: "since" is informational only and
     is never compared against today (2026 session == valid in 2027+). */
  try { const s = JSON.parse(localStorage.getItem(SESSION_KEY));
    const u = typeof s === "string" ? s : (s || {}).username;
    return u ? String(u).trim().toLowerCase() : null; }
  catch (e) { return null; }
}
function setSession(username) {
  if (username) {
    localStorage.setItem(SESSION_KEY, JSON.stringify({ username, since: new Date().toISOString() }));
    /* Cross-subdomain session cookie (Domain=.xtt.one): Developer and
       every other XTT subdomain read this to log in with no registry sync. */
    const u = loadUsers()[username];
    if (u && typeof xttWriteSessionCookie !== "undefined") xttWriteSessionCookie(u);
  } else {
    localStorage.removeItem(SESSION_KEY);
    if (typeof xttClearSessionCookie !== "undefined") xttClearSessionCookie();
  }
}
function readSessionCookie() {
  return typeof xttReadSessionCookie !== "undefined" ? xttReadSessionCookie() : null;
}
/* Accounts reads the cookie too: if the local session is gone (cleared
   storage, fresh browser profile) but the .xtt.one cookie is alive,
   restore the session from it. If the full record isn't on this device,
   keep a profile-only stub from the cookie so the profile renders and
   authorize can validate via the cookie; password operations need the
   real record (registry sync / import) and say so instead of failing. */
function restoreSessionFromCookie() {
  if (currentUsername() && loadUsers()[currentUsername()]) {
    const u = loadUsers()[currentUsername()];
    if (typeof xttWriteSessionCookie !== "undefined") xttWriteSessionCookie(u);
    return;
  }
  const c = readSessionCookie();
  if (!c) return;
  const users = loadUsers();
  if (!users[c.username]) {
    users[c.username] = { username: c.username, xuid: c.xuid, display: c.display,
      email: c.email, role: roleOf(c), bio: "", color: c.color || "#9b8cff",
      created: c.created, updatedAt: 0, salt: "", hash: "", cookieOnly: true };
    saveUsers(users);
  }
  localStorage.setItem(SESSION_KEY, JSON.stringify({ username: c.username, since: new Date().toISOString() }));
}

/* ---------- peer registry ---------- */
let peer = null;
function registryStatus(mode, detail) {
  const el = $("#registryStatus");
  if (!el) return;
  el.textContent =
    mode === "host" ? "Registry: hosting (" + detail + ")" :
    mode === "client" ? "Registry: online" :
    "Registry: offline — retrying";
}
function localRecords() {
  return Object.entries(loadUsers()).map(([username, u]) => ({ username, ...u }));
}
function cacheRecord(record) {
  if (!record) return;
  const users = loadUsers();
  const username = String(record.username || "").trim().toLowerCase();
  const { username: _drop, ...rest } = record;
  const prev = users[username];
  /* A registry host running an older sanitizer strips newer profile
     fields; never let that erase this device's banner/website/prefs. */
  if (prev) for (const k of ["banner","website","prefs","toneId","picture","passwordChangedAt","notifications"])
    if ((rest[k] === undefined || rest[k] === "" || rest[k] === null) && prev[k]) rest[k] = prev[k];
  users[username] = { ...rest, username, email: normEmail(rest.email), role: roleOf(rest),
    xuid: prev && prev.xuid ? xuidOf(prev) : xuidOf({ ...rest, username }) };
  saveUsers(users);
}
/* Pull everything the registry knows into local users so sign-in and the
   profile work even when this browser only ever saw the sync cache. */
function importRegistryCache() {
  if (!peer || !peer.registry) return;
  const users = loadUsers();
  for (const rec of Object.values(peer.registry)) {
    if (!rec || !rec.username) continue;
    const cur = users[rec.username];
    /* Never overwrite this device's credentials with a divergent registry
       record (same username, different salt/hash from another origin's
       signup): that silently replaced the password hash and broke every
       later sign-in. Profile sync only when hashes match, or when the
       local copy is a cookie-only stub with no credentials yet. */
    if (!cur || !cur.hash || (rec.hash === cur.hash &&
        ((rec.updatedAt || 0) >= (cur.updatedAt || 0) || roleOf(rec) !== roleOf(cur))))
      cacheRecord(rec);
  }
}
async function startPeer() {
  if (typeof XttAccountsPeer === "undefined") { registryStatus("offline"); return; }
  peer = new XttAccountsPeer({ onStatus: registryStatus, seedRecords: localRecords,
    onRecords: () => { importRegistryCache(); render(); updateAuthorizeLink(); } });
  await peer.start();
  importRegistryCache();
  /* Push stored accounts up so the registry has them for future sign-ins. */
  if (peer.online) {
    const mine = localRecords();
    if (mine.length) peer.request({ type: "sync-push", records: mine }).catch(() => {});
  }
}
const peerReady = startPeer();
/* Registry host tabs come and go: re-run election when the network or
   this tab comes back, instead of staying offline until a reload. */
window.addEventListener("online", () => { if (peer && !peer.online) peer.retryNow(); });
document.addEventListener("visibilitychange", () => {
  if (!document.hidden && peer && !peer.online) peer.retryNow();
});

/* ---------- password hashing (PBKDF2) ---------- */
const enc = new TextEncoder();
const toB64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
const fromB64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
/* Pure-JS PBKDF2-HMAC-SHA-256 fallback for insecure contexts (Safari on HTTP),
   where crypto.subtle is unavailable. Produces identical output to WebCrypto
   so accounts created either way verify either way. Signup never blocks. */
function xttSha256(bytes){
  const K=[0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
  let h=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
  const rr=(x,n)=>(x>>>n)|(x<<(32-n));
  const len=bytes.length,total=((len+9+63)>>6)<<6,msg=new Uint8Array(total);
  msg.set(bytes);msg[len]=0x80;
  const dv=new DataView(msg.buffer);dv.setUint32(total-4,len*8);
  const w=new Uint32Array(64);
  for(let off=0;off<total;off+=64){
    for(let i=0;i<16;i++)w[i]=dv.getUint32(off+i*4);
    for(let i=16;i<64;i++){const s0=rr(w[i-15],7)^rr(w[i-15],18)^(w[i-15]>>>3),s1=rr(w[i-2],17)^rr(w[i-2],19)^(w[i-2]>>>10);w[i]=(w[i-16]+s0+w[i-7]+s1)>>>0}
    let[a,b,c,d,e,f,g,hh]=h;
    for(let i=0;i<64;i++){
      const S1=rr(e,6)^rr(e,11)^rr(e,25),ch=(e&f)^(~e&g),t1=(hh+S1+ch+K[i]+w[i])>>>0;
      const S0=rr(a,2)^rr(a,13)^rr(a,22),maj=(a&b)^(a&c)^(b&c),t2=(S0+maj)>>>0;
      hh=g;g=f;f=e;e=(d+t1)>>>0;d=c;c=b;b=a;a=(t1+t2)>>>0;
    }
    h=[(h[0]+a)>>>0,(h[1]+b)>>>0,(h[2]+c)>>>0,(h[3]+d)>>>0,(h[4]+e)>>>0,(h[5]+f)>>>0,(h[6]+g)>>>0,(h[7]+hh)>>>0];
  }
  const out=new Uint8Array(32),od=new DataView(out.buffer);
  h.forEach((v,i)=>od.setUint32(i*4,v));return out;
}
async function xttPbkdf2(passwordBytes,saltBytes,iterations){
  let key=passwordBytes.length>64?xttSha256(passwordBytes):passwordBytes;
  const ipad=new Uint8Array(64),opad=new Uint8Array(64);
  for(let i=0;i<64;i++){const k=i<key.length?key[i]:0;ipad[i]=k^0x36;opad[i]=k^0x5c}
  const hmac=(data)=>{const inner=new Uint8Array(64+data.length);inner.set(ipad);inner.set(data,64);
    const ih=xttSha256(inner);const outer=new Uint8Array(96);outer.set(opad);outer.set(ih,64);return xttSha256(outer)};
  const first=new Uint8Array(saltBytes.length+4);first.set(saltBytes);first[saltBytes.length+3]=1;
  let u=hmac(first);const out=new Uint8Array(u);
  for(let i=1;i<iterations;i++){u=hmac(u);for(let j=0;j<32;j++)out[j]^=u[j];if(i%4000===0)await new Promise(r=>setTimeout(r,0))}
  return out;
}
function xttRandomBytes(n){
  const b=new Uint8Array(n);
  try{if(window.crypto&&crypto.getRandomValues)return crypto.getRandomValues(b)}catch(e){}
  for(let i=0;i<n;i++)b[i]=Math.floor(Math.random()*256);
  return b;
}
async function hashPassword(password, saltB64) {
  if (!(window.crypto && crypto.subtle)) return toB64(await xttPbkdf2(enc.encode(password), fromB64(saltB64), ITERATIONS));
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: fromB64(saltB64), iterations: ITERATIONS }, key, 256);
  return toB64(bits);
}
function newSalt() { return toB64(xttRandomBytes(16)); }
async function verify(user, password) {
  return (await hashPassword(password, user.salt)) === user.hash;
}

/* ---------- helpers ---------- */
const normUser = (u) => u.trim().toLowerCase();
function initials(display, username) {
  const parts = (display || username || "?").trim().split(/\s+/).filter(Boolean);
  if (!parts.length) return "?";
  return (parts[0][0] + (parts[1] ? parts[1][0] : "")).toUpperCase();
}

/* ---------- views ---------- */
/* ---------- My Account (mockup) helpers ---------- */
const ACCENTS = { Blue:"#3b82f6", Violet:"#8b5cf6", Pink:"#ec4899", Green:"#22c55e", Orange:"#f97316" };
const prefsOf = (u) => ({ language:"en", theme:"System", accent:"Blue", ...((u && u.prefs) || {}) });
const isVerified = (u) => Boolean(u) && (isFounder(u) || u.provider === "google");
function applyPrefs(u) {
  const prefs = prefsOf(u);
  document.body.style.setProperty("--acc", ACCENTS[prefs.accent] || ACCENTS.Blue);
  document.body.classList.toggle("light-acct", prefs.theme === "Light");
  document.documentElement.lang = prefs.language || "en";
}
function relTime(iso) {
  const t = Date.parse(iso || "");
  if (!t) return "Not changed yet";
  const days = Math.floor((Date.now() - t) / 864e5);
  if (days <= 0) return "Changed today";
  if (days === 1) return "Last changed yesterday";
  if (days < 7) return "Last changed " + days + " days ago";
  if (days < 30) { const w = Math.floor(days / 7);
    return "Last changed " + w + (w === 1 ? " week" : " weeks") + " ago"; }
  if (days < 365) { const m = Math.floor(days / 30);
    return "Last changed " + m + (m === 1 ? " month" : " months") + " ago"; }
  return "Last changed " + new Date(t).toLocaleDateString(undefined,
    { day:"numeric", month:"short", year:"numeric" });
}
function fillProfileForm(user) {
  $("#editDisplay").value = user.display || "";
  $("#editEmail").value = user.email || "";
  $("#editBio").value = user.bio || "";
  $("#editWebsite").value = user.website || "";
  $("#editColor").value = user.color || "#9b8cff";
  $("#bioCount").textContent = String(($("#editBio").value || "").length);
}
function render() {
  const username = currentUsername();
  const user = username ? loadUsers()[username] : null;
  const loggedIn = Boolean(user);
  $("#authView").hidden = loggedIn;
  $("#profileView").hidden = !loggedIn;
  document.body.classList.toggle("account-page", loggedIn);
  document.body.classList.toggle("auth-page", !loggedIn);
  const httpNotice = $("#httpNotice");
  if (httpNotice) httpNotice.hidden =
    !(location.protocol === "http:" && location.hostname !== "localhost");
  if (!loggedIn) { document.body.classList.remove("light-acct"); return; }
  applyPrefs(user);
  const banner = $("#exportBanner");
  if (banner) banner.hidden = !(justSignedUp || !hasExported(username));
  const ini = initials(user.display, username);
  const av = $("#avatar");
  av.textContent = user.picture ? "" : ini;
  av.style.backgroundImage = user.picture ? "url(" + JSON.stringify(user.picture) + ")" : "";
  const top = $("#topAvatar");
  top.textContent = user.picture ? "" : ini;
  top.style.backgroundImage = user.picture ? "url(" + JSON.stringify(user.picture) + ")" : "";
  const card = $("#bannerCard");
  card.classList.toggle("has-banner", Boolean(user.banner));
  card.style.backgroundImage = user.banner
    ? "linear-gradient(180deg,rgba(5,5,26,.05) 40%,rgba(5,5,26,.55)),url(" +
      JSON.stringify(user.banner) + ")" : "";
  $("#bannerRemove").hidden = !user.banner;
  $("#profileDisplay").textContent = user.display;
  const verified = isVerified(user);
  $("#verifiedCheck").hidden = !verified;
  const vp = $("#verifiedPill");
  vp.classList.toggle("unverified", !verified);
  vp.innerHTML = '<span class="dot"></span>' + (verified ? "Verified" : "Not verified");
  const badge = $("#profileBadge");
  badge.hidden = !isFounder(user);
  badge.textContent = isFounder(user) ? "★ Founder" : "";
  $("#profileEmailLine").textContent = user.email || ("@" + username);
  $("#profileHandle").textContent = "@" + username;
  const tone = user.toneId || "";
  $("#toneBadge").innerHTML = "&#9835;&nbsp; " +
    (tone ? "TONE ID " + tone : "TONE ID Not Connected");
  $("#toneStatusText").textContent = tone
    ? "Connected as " + tone : "Connect your TONE ID (VBC-XXXXXX)";
  $("#toneConnectBtn").textContent = tone ? "Disconnect" : "Connect";
  $("#profileBio").textContent = user.bio || "";
  $("#profileBio").hidden = !user.bio;
  const joined = new Date(user.created);
  $("#infoJoined").textContent = isNaN(joined) ? "—" : joined.toLocaleDateString("en-GB",
    { day:"numeric", month:"short", year:"numeric" });
  $("#profileSince").textContent = "Stored by XTT for future sign-ins";
  $("#infoEmail").textContent = user.email || "No email";
  const iev = $("#infoEmailVerified");
  iev.hidden = !user.email;
  iev.textContent = verified ? "Verified" : "Unverified";
  iev.classList.toggle("unverified", !verified);
  $("#infoPassword").textContent = relTime(user.passwordChangedAt);
  const prefs = prefsOf(user);
  $("#prefLanguage").value = prefs.language;
  $("#prefTheme").value = prefs.theme;
  $("#prefAccent").value = prefs.accent;
  $("#accentDot").style.background = ACCENTS[prefs.accent] || ACCENTS.Blue;
  document.querySelectorAll("#accentSwatches .swatch").forEach((el) =>
    el.classList.toggle("active", el.dataset.accent === prefs.accent));
  $("#notifToggle").checked = user.notifications !== false;
  let since = "";
  try { since = (JSON.parse(localStorage.getItem(SESSION_KEY)) || {}).since || ""; } catch (e) {}
  $("#sessionInfo").textContent = "This device is signed in as @" + username +
    (since ? " since " + new Date(since).toLocaleDateString(undefined,
      { day:"numeric", month:"short", year:"numeric" }) : "") +
    ". Your session cookie keeps you signed in across XTT subdomains for 30 days.";
  /* Don't clobber in-progress typing on registry re-renders. */
  const editing = ["editDisplay","editBio","editWebsite"].includes(
    document.activeElement && document.activeElement.id);
  if (!editing) fillProfileForm(user);
  $("#deleteConfirm").value = "";
  $("#pfpRemove").hidden = !user.picture;
}

/* ---------- tabs ---------- */
function showTab(which) {
  const login = which === "login";
  $("#loginForm").hidden = !login;
  $("#signupForm").hidden = login;
  $("#tabLogin").classList.toggle("active", login);
  $("#tabSignup").classList.toggle("active", !login);
  $("#tabLogin").setAttribute("aria-selected", String(login));
  $("#tabSignup").setAttribute("aria-selected", String(!login));
}
$("#tabLogin").addEventListener("click", () => showTab("login"));
$("#tabSignup").addEventListener("click", () => showTab("signup"));
$("#gotoSignup").addEventListener("click", (e) => { e.preventDefault(); showTab("signup"); });

/* ---------- signup ---------- */
let signingUp = false;
$("#signupForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  if (signingUp) return;
  signingUp = true;
  const submitBtn = e.target.querySelector('[type="submit"]');
  if (submitBtn) { submitBtn.disabled = true; submitBtn.textContent = "Creating…"; }
  try { await signup(e); }
  finally {
    signingUp = false;
    if (submitBtn) { submitBtn.disabled = false; submitBtn.textContent = "Create free account"; }
  }
});
async function signup(e) {
  showError("signupError", "");
  const display = $("#suDisplay").value.trim();
  const username = normUser($("#suUser").value);
  const email = normEmail($("#suEmail").value);
  const pass = $("#suPass").value;
  if (!/^[a-z0-9_.\-]{3,32}$/.test(username))
    return showError("signupError", "Username must be 3–32 characters: letters, numbers, _ . -");
  if (pass.length < 8) return showError("signupError", "Password needs at least 8 characters.");
  if (pass !== $("#suPass2").value) return showError("signupError", "Passwords don't match.");
  const salt = newSalt();
  const record = {
    username, xuid: newXuid(), display, email, role: roleOf({ email }), bio: "", color: "#9b8cff",
    created: new Date().toISOString(), updatedAt: Date.now(),
    salt, hash: await hashPassword(pass, salt),
  };
  /* Already registered (this device or the registry) is not a dead end:
     if the password matches the existing account, this is a sign-in —
     recover the session instead of bouncing the user between a failing
     sign-in and a "username taken" signup forever. */
  const existingLocal = loadUsers()[username] ||
    (email ? Object.values(loadUsers()).find((u) => normEmail(u.email) === email) : null);
  if (existingLocal && existingLocal.hash && await verify(existingLocal, pass)) {
    setSession(existingLocal.username);
    e.target.reset(); render(); updateAuthorizeLink();
    toast("Welcome back, " + (existingLocal.display || existingLocal.username) + " ✓");
    return;
  }
  await Promise.race([peerReady, new Promise((r) => setTimeout(r, 6000))]);
  if (peer && peer.online) {
    const reply = await peer.request({ type: "register", record }).catch(() => null);
    if (reply && !reply.ok) {
      if (reply.error === "username-taken" || reply.error === "email-taken") {
        const ident = reply.error === "email-taken" && email ? email : username;
        const sr = await peer.request({ type: "get-salt", identifier: ident }).catch(() => null);
        if (sr && sr.ok) {
          const hash = await hashPassword(pass, sr.salt);
          const login = await peer.request({ type: "login", identifier: ident, hash }).catch(() => null);
          if (login && login.ok && login.record) {
            cacheRecord(login.record);
            setSession(login.record.username);
            e.target.reset(); render(); updateAuthorizeLink();
            toast("Welcome back, " + (login.record.display || login.record.username) + " ✓");
            return;
          }
        }
        return showError("signupError", reply.error === "username-taken"
          ? "That username is already registered and that password doesn't match it. Sign in, recover from your account file, or pick another username."
          : "That email is already registered and that password doesn't match it. Sign in or recover from your account file.");
      }
      return showError("signupError", "Registry rejected the signup (" + reply.error + ").");
    }
    if (reply && reply.ok) cacheRecord(reply.record);
    else if (!existingLocal) cacheRecord(record);
    else return showError("signupError", "That account already exists on this device. Sign in instead.");
  } else {
    if (existingLocal)
      return showError("signupError", "That account already exists on this device and that password doesn't match it. Sign in or recover from your account file.");
    cacheRecord(record);
  }
  setSession(username);
  justSignedUp = true;
  e.target.reset();
  render();
  toast(isFounder(record) ? "Welcome, Founder ★ Export your account file above."
    : "Welcome to XTT, " + display + " ✓ Export your account file above.");
}

/* Sign-in lives on /authorize/?id=#ACCOUNT%/[account]/account.select */
function updateAuthorizeLink(){const l=$("#authorizeLink");if(!l)return;const known=Object.keys(loadUsers());
  l.href="/authorize/?id=#ACCOUNT%/"+(known.length?encodeURIComponent(known[0]):"[account]")+"/account.select"}
$("#logoutBtn").addEventListener("click", () => {
  setSession(null); render(); updateAuthorizeLink(); toast("Logged out");
});

/* ---------- profile sync (shared by edit/pfp/banner/prefs/tone) ---------- */
function profilePatchOf(u) {
  return { display:u.display, email:u.email, bio:u.bio || "", color:u.color || "#9b8cff",
    picture:u.picture || "", banner:u.banner || "", website:u.website || "",
    prefs:prefsOf(u), toneId:u.toneId || "",
    passwordChangedAt:u.passwordChangedAt || "",
    notifications:u.notifications !== false, xuid:xuidOf(u) };
}
function syncProfile(username) {
  const u = loadUsers()[username];
  if (!u) return;
  if (typeof xttWriteSessionCookie !== "undefined") xttWriteSessionCookie(u);
  if (peer && peer.online && u.hash)
    peer.request({ type:"update-profile", username, proof:u.hash, patch:profilePatchOf(u) })
      .then((r) => { if (r && r.ok) cacheRecord(r.record); }).catch(() => {});
}
function saveProfileFields(fields, msg) {
  const username = currentUsername(), users = loadUsers(), u = users[username];
  if (!u) return false;
  Object.assign(u, fields);
  u.role = roleOf(u);
  u.updatedAt = Date.now();
  saveUsers(users);
  render();
  syncProfile(username);
  if (msg) toast(msg);
  return true;
}

/* ---------- edit profile ---------- */
$("#editBio").addEventListener("input", (e) =>
  { $("#bioCount").textContent = String(e.target.value.length); });
$("#cancelEdit").addEventListener("click", () => {
  const u = loadUsers()[currentUsername()];
  if (u) fillProfileForm(u);
  showError("editError", "");
  toast("Changes cancelled");
});
$("#editForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  showError("editError", "");
  const username = currentUsername();
  if (!loadUsers()[username]) return;
  const display = $("#editDisplay").value.trim();
  if (!display) return showError("editError", "Display name can't be empty.");
  let website = $("#editWebsite").value.trim();
  if (website) {
    if (!/^https?:\/\//i.test(website)) website = "https://" + website;
    try { const url = new URL(website);
      if (!url.hostname.includes(".")) throw new Error("bad host");
      website = url.href;
    } catch (err) { return showError("editError", "That website address doesn't look right."); }
  }
  saveProfileFields({
    display,
    email: normEmail($("#editEmail").value),
    bio: $("#editBio").value.trim().slice(0, 160),
    website,
    color: $("#editColor").value,
  }, "Profile saved ✓");
});

/* ---------- profile picture / banner upload with cropping ----------
   Picking a file opens a crop modal: drag to position, pinch / scroll /
   slider to zoom. Square for the pfp, wide 3:1 for the banner. Confirm
   renders the chosen region to a small JPEG data URL so it can live in
   the local record and sync through the registry profile. */
async function savePicture(dataUrl){
  saveProfileFields({ picture:dataUrl },
    dataUrl ? "Profile picture updated ✓" : "Profile picture removed");
}
const crop = { kind:null, img:null, url:"", nw:0, nh:0,
  vw:0, vh:0, scale:1, minScale:1, x:0, y:0, pointers:new Map(), pinchDist:0 };
const cropStage = $("#cropStage"), cropImg = $("#cropImg"), cropZoom = $("#cropZoom");
function cropClamp() {
  crop.x = Math.min(0, Math.max(crop.vw - crop.nw * crop.scale, crop.x));
  crop.y = Math.min(0, Math.max(crop.vh - crop.nh * crop.scale, crop.y));
}
function cropRender() {
  cropClamp();
  cropImg.style.width = crop.nw + "px";
  cropImg.style.height = crop.nh + "px";
  cropImg.style.transform =
    "translate(" + crop.x + "px," + crop.y + "px) scale(" + crop.scale + ")";
  cropZoom.value = String(Math.round(crop.scale / crop.minScale * 100));
}
function cropSetScale(next, cx, cy) {
  const clamped = Math.min(crop.minScale * 4, Math.max(crop.minScale, next));
  if (cx === undefined) { cx = crop.vw / 2; cy = crop.vh / 2; }
  /* keep the image point under (cx,cy) fixed while zooming */
  crop.x = cx - (cx - crop.x) * (clamped / crop.scale);
  crop.y = cy - (cy - crop.y) * (clamped / crop.scale);
  crop.scale = clamped;
  cropRender();
}
function cropResetView() {
  crop.scale = crop.minScale;
  crop.x = (crop.vw - crop.nw * crop.scale) / 2;
  crop.y = (crop.vh - crop.nh * crop.scale) / 2;
  cropRender();
}
function cropClose() {
  $("#cropOverlay").hidden = true;
  document.body.classList.remove("crop-open");
  crop.pointers.clear();
  if (crop.url && crop.url.startsWith("blob:")) URL.revokeObjectURL(crop.url);
  crop.kind = null; crop.img = null; crop.url = "";
  cropImg.removeAttribute("src");
}
function loadCropImage(file) {
  /* iOS Safari: decode() can reject HEIC/large photos that a plain <img>
     load handles fine, and file.type is sometimes empty. Try object URL
     load first, then a FileReader data URL as the last resort. */
  const trySrc = (src) => new Promise((resolve, reject) => {
    const img = new Image();
    img.onload = () => img.naturalWidth ? resolve(img) : reject(new Error("empty image"));
    img.onerror = () => reject(new Error("load failed"));
    img.src = src;
    if (img.decode) img.decode().then(() => {
      if (img.naturalWidth) resolve(img);
    }).catch(() => { /* onload/onerror above decide */ });
  });
  const url = URL.createObjectURL(file);
  return trySrc(url).then((img) => ({ img, url })).catch(() =>
    new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => trySrc(reader.result)
        .then((img) => { URL.revokeObjectURL(url); resolve({ img, url:reader.result }); })
        .catch(reject);
      reader.onerror = () => reject(new Error("read failed"));
      reader.readAsDataURL(file);
    }).catch((err) => { URL.revokeObjectURL(url); throw err; }));
}
async function openCropper(kind, file) {
  showError("pfpError", "");
  if (!file) return;
  const looksImage = /^image\//.test(file.type || "") || !file.type ||
    /\.(heic|heif|jpe?g|png|gif|webp|bmp|avif)$/i.test(file.name || "");
  if (!looksImage) return showError("pfpError", "Choose an image file.");
  if (file.size > 12 * 1024 * 1024)
    return showError("pfpError", "That image is too large (12 MB max).");
  let img, url;
  try {
    ({ img, url } = await loadCropImage(file));
  } catch (err) {
    return showError("pfpError", "Upload failed: could not read that image.");
  }
  crop.kind = kind; crop.img = img; crop.url = url;
  crop.nw = img.naturalWidth; crop.nh = img.naturalHeight;
  $("#cropTitle").textContent = kind === "pfp" ? "Crop profile picture" : "Crop banner";
  cropStage.classList.toggle("is-pfp", kind === "pfp");
  cropStage.classList.toggle("is-banner", kind === "banner");
  $("#cropOverlay").hidden = false;
  document.body.classList.add("crop-open");
  /* measure after the modal is visible so the stage has real size */
  crop.vw = cropStage.clientWidth;
  crop.vh = kind === "pfp" ? crop.vw : Math.round(crop.vw / 3);
  cropStage.style.height = crop.vh + "px";
  cropImg.src = url;
  crop.minScale = Math.max(crop.vw / crop.nw, crop.vh / crop.nh);
  cropResetView();
  try { $("#cropConfirm").focus({ preventScroll:true }); } catch (e) {}
}
function cropOutput() {
  const kind = crop.kind;
  const sx = -crop.x / crop.scale, sy = -crop.y / crop.scale;
  const sw = crop.vw / crop.scale, sh = crop.vh / crop.scale;
  const c = document.createElement("canvas");
  const render = (w, h, q) => {
    c.width = w; c.height = h;
    c.getContext("2d").drawImage(crop.img, sx, sy, sw, sh, 0, 0, w, h);
    return c.toDataURL("image/jpeg", q);
  };
  if (kind === "pfp") {
    let url = render(256, 256, 0.85);
    if (url.length > 78000) url = render(256, 256, 0.6);
    if (url.length > 80000) throw new Error("could not shrink that image enough");
    return url;
  }
  let url = render(1200, 400, 0.82);
  if (url.length > 148000) url = render(1200, 400, 0.6);
  if (url.length > 150000) url = render(900, 300, 0.65);
  if (url.length > 150000) throw new Error("could not shrink that image enough");
  return url;
}
$("#cropConfirm").addEventListener("click", async () => {
  if (!crop.kind) return;
  try {
    const url = cropOutput(), kind = crop.kind;
    cropClose();
    if (kind === "pfp") await savePicture(url);
    else saveProfileFields({ banner:url }, "Banner updated ✓");
  } catch (err) {
    cropClose();
    showError("pfpError", "Upload failed: " + err.message);
  }
});
$("#cropCancel").addEventListener("click", cropClose);
$("#cropOverlay").addEventListener("pointerdown", (e) => {
  if (e.target === e.currentTarget) cropClose();
});
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && crop.kind) cropClose();
});
$("#cropReset").addEventListener("click", cropResetView);
cropZoom.addEventListener("input", (e) =>
  cropSetScale(crop.minScale * Number(e.target.value) / 100));
$("#cropZoomIn").addEventListener("click", () => cropSetScale(crop.scale * 1.25));
$("#cropZoomOut").addEventListener("click", () => cropSetScale(crop.scale / 1.25));
cropStage.addEventListener("wheel", (e) => {
  e.preventDefault();
  const r = cropStage.getBoundingClientRect();
  cropSetScale(crop.scale * (e.deltaY < 0 ? 1.1 : 1 / 1.1),
    e.clientX - r.left, e.clientY - r.top);
}, { passive:false });
cropStage.addEventListener("dblclick", cropResetView);
cropStage.addEventListener("pointerdown", (e) => {
  cropStage.setPointerCapture(e.pointerId);
  crop.pointers.set(e.pointerId, { x:e.clientX, y:e.clientY });
  if (crop.pointers.size === 2) {
    const [a, b] = [...crop.pointers.values()];
    crop.pinchDist = Math.hypot(a.x - b.x, a.y - b.y);
  }
});
cropStage.addEventListener("pointermove", (e) => {
  const prev = crop.pointers.get(e.pointerId);
  if (!prev) return;
  const dx = e.clientX - prev.x, dy = e.clientY - prev.y;
  crop.pointers.set(e.pointerId, { x:e.clientX, y:e.clientY });
  if (crop.pointers.size === 1) {
    crop.x += dx; crop.y += dy;
    cropRender();
  } else if (crop.pointers.size === 2) {
    const [a, b] = [...crop.pointers.values()];
    const dist = Math.hypot(a.x - b.x, a.y - b.y);
    const r = cropStage.getBoundingClientRect();
    if (crop.pinchDist > 0)
      cropSetScale(crop.scale * dist / crop.pinchDist,
        (a.x + b.x) / 2 - r.left, (a.y + b.y) / 2 - r.top);
    crop.pinchDist = dist;
    crop.x += dx / 2; crop.y += dy / 2;
    cropRender();
  }
});
const cropPointerEnd = (e) => {
  crop.pointers.delete(e.pointerId);
  if (crop.pointers.size < 2) crop.pinchDist = 0;
};
cropStage.addEventListener("pointerup", cropPointerEnd);
cropStage.addEventListener("pointercancel", cropPointerEnd);
$("#pfpFile").addEventListener("click", (e) => { e.target.value = ""; });
$("#pfpFile").addEventListener("change", (e) => {
  const file = e.target.files && e.target.files[0];
  openCropper("pfp", file);
});
$("#pfpRemove").addEventListener("click", () => savePicture(""));
$("#bannerFile").addEventListener("click", (e) => { e.target.value = ""; });
$("#bannerFile").addEventListener("change", (e) => {
  const file = e.target.files && e.target.files[0];
  openCropper("banner", file);
});
$("#bannerRemove").addEventListener("click", () =>
  saveProfileFields({ banner:"" }, "Banner removed"));

/* ---------- preferences / tone / account rows / chrome ---------- */
function savePrefs(patch) {
  const u = loadUsers()[currentUsername()];
  if (!u) return;
  const prefs = { ...prefsOf(u), ...patch };
  const fields = { prefs };
  if (patch.accent && ACCENTS[patch.accent]) fields.color = ACCENTS[patch.accent];
  saveProfileFields(fields, "Preferences saved ✓");
}
$("#prefLanguage").addEventListener("change", (e) => savePrefs({ language:e.target.value }));
$("#prefTheme").addEventListener("change", (e) => savePrefs({ theme:e.target.value }));
$("#prefAccent").addEventListener("change", (e) => savePrefs({ accent:e.target.value }));
(function buildSwatches() {
  const wrap = $("#accentSwatches");
  for (const [name, hex] of Object.entries(ACCENTS)) {
    const b = document.createElement("button");
    b.type = "button"; b.className = "swatch"; b.dataset.accent = name;
    b.title = name; b.setAttribute("aria-label", name + " accent");
    b.style.background = hex;
    b.addEventListener("click", () => savePrefs({ accent:name }));
    wrap.appendChild(b);
  }
})();
$("#notifToggle").addEventListener("change", (e) =>
  saveProfileFields({ notifications:e.target.checked },
    e.target.checked ? "Notifications on" : "Notifications off"));
$("#toneConnectBtn").addEventListener("click", () => {
  const u = loadUsers()[currentUsername()];
  if (!u) return;
  if (u.toneId) {
    if (confirm("Disconnect TONE ID " + u.toneId + "?"))
      saveProfileFields({ toneId:"" }, "TONE ID disconnected");
    return;
  }
  const entered = prompt("Enter your TONE ID (like VBC-XXXXXX):", "");
  if (entered === null) return;
  const toneId = entered.trim().toUpperCase();
  if (!/^[A-Z]{3}-[A-Z0-9]{6}$/.test(toneId))
    return toast("That doesn't look like a TONE ID (VBC-XXXXXX)");
  saveProfileFields({ toneId }, "TONE ID connected ✓");
});
$("#infoEmailRow").addEventListener("click", () => {
  const u = loadUsers()[currentUsername()];
  if (!u) return;
  const entered = prompt("Email for your XTT Account:", u.email || "");
  if (entered === null) return;
  const email = normEmail(entered);
  if (email && !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email))
    return toast("That email doesn't look right");
  saveProfileFields({ email }, "Email saved ✓");
});
function scrollToPanel(id) {
  const el = document.getElementById(id);
  if (el) el.scrollIntoView({ behavior:"smooth", block:"start" });
  document.querySelectorAll(".side-item[data-scroll], .acct-bottomnav [data-scroll]").forEach((b) =>
    b.classList.toggle("active", b.dataset.scroll === id));
  $("#sidebar").classList.remove("open");
  $("#sidebarScrim").hidden = true;
}
document.querySelectorAll("[data-scroll]").forEach((el) =>
  el.addEventListener("click", (e) => { e.preventDefault(); scrollToPanel(el.dataset.scroll); }));
$("#infoPasswordRow").addEventListener("click", () => {
  scrollToPanel("securityPanel");
  setTimeout(() => $("#passCurrent").focus(), 450);
});
$("#menuBtn").addEventListener("click", () => {
  $("#sidebar").classList.add("open");
  $("#sidebarScrim").hidden = false;
});
$("#sidebarScrim").addEventListener("click", () => {
  $("#sidebar").classList.remove("open");
  $("#sidebarScrim").hidden = true;
});
$("#bellBtn").addEventListener("click", () => {
  $("#bellDot").hidden = true;
  toast("No new notifications");
});
$("#topAvatar").addEventListener("click", () => scrollToPanel("accountMain"));
$("#sessionSignOut").addEventListener("click", () => $("#logoutBtn").click());
$("#searchInput").addEventListener("keydown", (e) => {
  if (e.key !== "Enter") return;
  const q = e.target.value.trim();
  if (q) location.assign("https://search.xtt.one/keyword:" + encodeURIComponent(q));
});
document.addEventListener("keydown", (e) => {
  if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k" && currentUsername()) {
    e.preventDefault();
    const input = $("#searchInput");
    if (input && input.offsetParent !== null) input.focus();
  }
});


/* ---------- change password ---------- */
$("#passForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  showError("passError", "");
  const username = currentUsername();
  const users = loadUsers();
  const user = users[username];
  if (!user) return;
  if (!user.hash)
    return showError("passError", "This session came from your sign-in cookie; the full account record hasn't synced to this browser yet, so the password can't be changed here yet.");
  if (!(await verify(user, $("#passCurrent").value)))
    return showError("passError", "Current password is wrong.");
  const next = $("#passNew").value;
  if (next.length < 8) return showError("passError", "New password needs at least 8 characters.");
  if (next !== $("#passNew2").value) return showError("passError", "New passwords don't match.");
  const oldHash = user.hash;
  user.salt = newSalt();
  user.hash = await hashPassword(next, user.salt);
  user.passwordChangedAt = new Date().toISOString();
  user.updatedAt = Date.now();
  saveUsers(users);
  if (peer && peer.online)
    peer.request({ type: "change-password", username, proof: oldHash,
      salt: user.salt, hash: user.hash }).catch(() => {});
  e.target.reset();
  toast("Password changed ✓ Export a fresh backup.");
});

/* ---------- export / import ---------- */
function hasExported(username) {
  try { return Boolean((JSON.parse(localStorage.getItem(EXPORTED_KEY)) || {})[username]); }
  catch (e) { return false; }
}
function markExported(username) {
  try {
    const map = JSON.parse(localStorage.getItem(EXPORTED_KEY)) || {};
    map[username] = new Date().toISOString();
    localStorage.setItem(EXPORTED_KEY, JSON.stringify(map));
  } catch (e) {}
}
function exportAccount() {
  const username = currentUsername();
  const user = loadUsers()[username];
  if (!user) return;
  const payload = {
    format: "xttaccount", version: 1, exported: new Date().toISOString(),
    username, account: user,
  };
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" }));
  a.download = username + ".xttaccount.json";
  a.click();
  URL.revokeObjectURL(a.href);
  markExported(username);
  justSignedUp = false;
  render();
  toast("Account file exported — keep it safe");
}
$("#exportBtn").addEventListener("click", exportAccount);
$("#exportNowBtn").addEventListener("click", exportAccount);
$("#exportLaterBtn").addEventListener("click", () => {
  justSignedUp = false;
  $("#exportBanner").hidden = true;
});
async function importFile(file, errorId) {
  showError(errorId, "");
  try {
    const data = JSON.parse(await file.text());
    if (data.format !== "xttaccount" || !data.username || !data.account ||
        !data.account.salt || !data.account.hash)
      throw new Error("That file is not an XTT account file.");
    const username = normUser(String(data.username));
    const users = loadUsers();
    if (users[username] &&
        !confirm("An account @" + username + " already exists. Replace the stored copy with the imported one?"))
      return;
    users[username] = { ...data.account, xuid: xuidOf({ ...data.account, username }) };
    saveUsers(users);
    setSession(null);
    render();
    updateAuthorizeLink();showTab("login");
    toast("Imported @" + username + " — log in with its password");
  } catch (err) {
    showError(errorId, "Import failed: " + err.message);
  }
}
$("#importFileAuth").addEventListener("change", (e) => {
  if (e.target.files[0]) importFile(e.target.files[0], "importErrorAuth");
  e.target.value = "";
});
$("#importFileProfile").addEventListener("change", (e) => {
  if (e.target.files[0]) importFile(e.target.files[0], "importErrorProfile");
  e.target.value = "";
});

/* ---------- delete ---------- */
$("#deleteBtn").addEventListener("click", () => {
  const username = currentUsername();
  if (!username) return;
  if (normUser($("#deleteConfirm").value) !== username) {
    toast("Type your username exactly to confirm");
    return;
  }
  if (!confirm("Delete @" + username + " permanently? This removes your stored XTT account.")) return;
  const users = loadUsers();
  const proof = users[username] && users[username].hash;
  delete users[username];
  saveUsers(users);
  if (peer && peer.online && proof)
    peer.request({ type: "delete", username, proof }).catch(() => {});
  setSession(null);
  render();
  toast("Account deleted");
});


/* ---------- Sign in with Google ----------
   OpenID Connect implicit id_token flow (no backend, no client secret —
   the client ID is public). Google redirects back to accounts.xtt.one/
   with the id_token in the URL fragment; we clear it from the address
   bar immediately, verify the RS256 signature against Google's JWKS,
   check iss/aud/exp/nonce/state, then create or link the XTT Account
   (username derived from the email) and set the normal xtt_session
   cookie, so every XTT subdomain (Paper Clash included) just works.
   Google Cloud must list redirect URI https://accounts.xtt.one/ and
   JavaScript origin https://accounts.xtt.one for this client. */
const GOOGLE_CLIENT_ID = "35711238290-slekpkt4i8bfol4offfovsndt77uud9v.apps.googleusercontent.com";
const GOOGLE_NONCE_KEY = "xttaccounts.googleNonce.v1";
const GOOGLE_STATE_KEY = "xttaccounts.googleState.v1";
const GOOGLE_RETURN_KEY = "xttaccounts.googleReturn.v1";
function googleRandomToken() {
  return Array.from(xttRandomBytes(24), (b) => "0123456789abcdefghijklmnopqrstuvwxyz"[b % 36]).join("");
}
function startGoogleSignIn(returnTo) {
  showError("googleError", "");
  const nonce = googleRandomToken(), state = googleRandomToken();
  try {
    sessionStorage.setItem(GOOGLE_NONCE_KEY, nonce);
    sessionStorage.setItem(GOOGLE_STATE_KEY, state);
    if (returnTo) sessionStorage.setItem(GOOGLE_RETURN_KEY, returnTo);
    else sessionStorage.removeItem(GOOGLE_RETURN_KEY);
  } catch (e) {}
  const params = new URLSearchParams({
    client_id: GOOGLE_CLIENT_ID,
    redirect_uri: location.origin + "/",
    response_type: "id_token",
    scope: "openid email profile",
    nonce, state,
    prompt: "select_account",
  });
  location.assign("https://accounts.google.com/o/oauth2/v2/auth?" + params.toString());
}
$("#googleSignIn").addEventListener("click", () => startGoogleSignIn(""));
function b64UrlToBytes(s) {
  const b64 = String(s).replace(/-/g, "+").replace(/_/g, "/");
  const padded = b64 + "=".repeat((4 - b64.length % 4) % 4);
  return Uint8Array.from(atob(padded), (c) => c.charCodeAt(0));
}
function b64UrlToJson(s) {
  return JSON.parse(decodeURIComponent(escape(atob(
    String(s).replace(/-/g, "+").replace(/_/g, "/")))));
}
async function verifyGoogleIdToken(token, expectedNonce) {
  const parts = String(token || "").split(".");
  if (parts.length !== 3) throw new Error("malformed Google token");
  const header = b64UrlToJson(parts[0]);
  const claims = b64UrlToJson(parts[1]);
  if (header.alg !== "RS256" || !header.kid) throw new Error("unexpected Google token header");
  if (!window.crypto || !crypto.subtle)
    throw new Error("Google sign-in needs the HTTPS address");
  const certs = await (await fetch("https://www.googleapis.com/oauth2/v3/certs")).json();
  const jwk = (certs.keys || []).find((k) => k.kid === header.kid);
  if (!jwk) throw new Error("Google signing key not found");
  const key = await crypto.subtle.importKey("jwk",
    { kty: jwk.kty, n: jwk.n, e: jwk.e },
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
  const ok = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key,
    b64UrlToBytes(parts[2]), enc.encode(parts[0] + "." + parts[1]));
  if (!ok) throw new Error("Google token signature check failed");
  const now = Math.floor(Date.now() / 1000);
  if (claims.iss !== "https://accounts.google.com" && claims.iss !== "accounts.google.com")
    throw new Error("unexpected Google token issuer");
  if (claims.aud !== GOOGLE_CLIENT_ID) throw new Error("Google token was not issued for XTT");
  if (!claims.exp || claims.exp <= now) throw new Error("Google sign-in expired — try again");
  if (claims.iat && claims.iat > now + 300) throw new Error("Google token clock check failed");
  if (!expectedNonce || claims.nonce !== expectedNonce)
    throw new Error("Google sign-in nonce mismatch — try again");
  if (!claims.sub || !claims.email) throw new Error("Google did not share an email address");
  if (claims.email_verified !== true && claims.email_verified !== "true")
    throw new Error("That Google email is not verified");
  return claims;
}
/* Username from the email local part: "milan.games+xtt@gmail.com" ->
   "milan.games". Collisions with a different account get a short
   deterministic suffix from the Google subject id. */
function googleUsername(email, sub, users) {
  let base = normEmail(email).split("@")[0].split("+")[0]
    .replace(/[^a-z0-9_.\-]/g, ".").replace(/\.{2,}/g, ".")
    .replace(/^[._\-]+|[._\-]+$/g, "").slice(0, 32).replace(/[._\-]+$/, "");
  if (base.length < 3) base = (base + "_xtt").slice(0, 32);
  const takenByOther = (u) => users[u] && normEmail(users[u].email) !== normEmail(email)
    && users[u].googleSub !== sub;
  if (!takenByOther(base)) return base;
  let h = 0;
  for (const ch of String(sub)) h = (Math.imul(h, 31) + ch.charCodeAt(0)) >>> 0;
  for (let i = 0; ; i++) {
    const suffix = "-" + (h + i).toString(36).slice(-4);
    const candidate = base.slice(0, 32 - suffix.length).replace(/[._\-]+$/, "") + suffix;
    if (!takenByOther(candidate)) return candidate;
  }
}
async function signInWithGoogleClaims(claims) {
  const email = normEmail(claims.email);
  const display = String(claims.name || email.split("@")[0]).slice(0, 48);
  const picture = /^https:\/\//.test(claims.picture || "") ? String(claims.picture).slice(0, 300) : "";
  /* Give the registry a brief chance to sync so an existing account on
     this email (password or Google) is linked instead of duplicated. */
  await Promise.race([peerReady, new Promise((r) => setTimeout(r, 4000))]);
  importRegistryCache();
  let found = findLocalAccount(email);
  if (!found) {
    const bySub = Object.values(loadUsers()).find((u) => u.googleSub === claims.sub);
    if (bySub) found = { username: bySub.username, user: bySub };
  }
  if (found) {
    const users = loadUsers();
    const u = users[found.username];
    const wasGoogle = u.provider === "google";
    u.email = email;
    u.provider = "google";
    u.googleSub = claims.sub;
    if (picture && !/^data:/.test(u.picture||"")) u.picture = picture; /* keep uploaded pfp */
    if (!u.display || wasGoogle) u.display = display;
    u.role = roleOf(u);
    u.updatedAt = Date.now();
    saveUsers(users);
    setSession(found.username);
    if (peer && peer.online && u.hash)
      peer.request({ type: "update-profile", username: found.username, proof: u.hash,
        patch: profilePatchOf(u) }).catch(() => {});
    return found.username;
  }
  const username = googleUsername(email, claims.sub, loadUsers());
  /* Random unknown password: the record stays valid for registry sync,
     but sign-in is via Google. XUID is derived from the Google subject
     so it is the same on every device. */
  const salt = newSalt();
  const record = {
    username,
    xuid: typeof xttDeriveXuid !== "undefined"
      ? xttDeriveXuid({ username, created: "google:" + claims.sub, salt: claims.sub })
      : newXuid(),
    display, email, role: roleOf({ email }), bio: "", color: "#9b8cff",
    created: new Date().toISOString(), updatedAt: Date.now(),
    salt, hash: await hashPassword(toB64(xttRandomBytes(32)), salt),
    provider: "google", googleSub: claims.sub, picture,
  };
  cacheRecord(record);
  if (peer && peer.online) {
    const reply = await peer.request({ type: "register", record }).catch(() => null);
    if (reply && reply.ok && reply.record) cacheRecord({ ...reply.record,
      provider: "google", googleSub: claims.sub, picture });
    else if (reply && !reply.ok &&
        (reply.error === "username-taken" || reply.error === "email-taken")) {
      /* Registered elsewhere first: pull it and sign into that account —
         Google just verified ownership of the email. */
      const pulled = await peer.request({ type: "sync-pull" }).catch(() => null);
      if (pulled && pulled.records) {
        xttMergeRecords(peer.registry, pulled.records);
        peer.saveCache(); importRegistryCache();
        const existing = findLocalAccount(email);
        if (existing) {
          const users = loadUsers();
          users[existing.username].provider = "google";
          users[existing.username].googleSub = claims.sub;
          if (picture) users[existing.username].picture = picture;
          saveUsers(users);
          setSession(existing.username);
          return existing.username;
        }
      }
    }
  }
  setSession(username);
  markExported(username); /* recoverable via Google; no export nag */
  return username;
}
async function handleGoogleRedirect() {
  const hash = new URLSearchParams(location.hash.replace(/^#/, ""));
  if (!hash.has("id_token") && !hash.has("error")) return false;
  /* Strip the token from the address bar/history before anything async. */
  history.replaceState(null, "", location.pathname + location.search);
  let expectedNonce = "", expectedState = "", returnTo = "";
  try {
    expectedNonce = sessionStorage.getItem(GOOGLE_NONCE_KEY) || "";
    expectedState = sessionStorage.getItem(GOOGLE_STATE_KEY) || "";
    returnTo = sessionStorage.getItem(GOOGLE_RETURN_KEY) || "";
    sessionStorage.removeItem(GOOGLE_NONCE_KEY);
    sessionStorage.removeItem(GOOGLE_STATE_KEY);
    sessionStorage.removeItem(GOOGLE_RETURN_KEY);
  } catch (e) {}
  try {
    if (hash.has("error")) throw new Error("Google sign-in was cancelled or denied");
    if (!expectedState || hash.get("state") !== expectedState)
      throw new Error("Google sign-in state mismatch — try again");
    const claims = await verifyGoogleIdToken(hash.get("id_token"), expectedNonce);
    const username = await signInWithGoogleClaims(claims);
    render(); updateAuthorizeLink();
    const u = loadUsers()[username];
    toast(isFounder(u) ? "Welcome, Founder ★" : "Welcome, " + (u.display || username) + " ✓");
    /* Opened as a popup (e.g. Paper Clash): the opener watches the
       xtt_session cookie and closes us; close ourselves as a backup. */
    if (returnTo === "popup" || window.opener)
      setTimeout(() => { try { window.close(); } catch (e) {} }, 700);
  } catch (err) {
    showTab("login");
    showError("googleError", err.message || "Google sign-in failed");
    toast(err.message || "Google sign-in failed");
  }
  return true;
}

/* ---------- init ---------- */
restoreSessionFromCookie();
render();updateAuthorizeLink();
(async function(){const q=new URLSearchParams(location.search);
  if(await handleGoogleRedirect())return;
  if(q.get("provider")==="google"&&!currentUsername()){
    startGoogleSignIn(q.get("return")==="popup"?"popup":"");return;}
  if(q.get("signup")==="1"&&!currentUsername())showTab("signup");
  const msg=q.get("msg");if(msg&&!currentUsername()){showError("signupError",msg);toast(msg)}
  if(q.has("signup")||q.has("msg"))history.replaceState(null,"",location.pathname+location.hash);
})();
