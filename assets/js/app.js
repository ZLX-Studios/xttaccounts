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
  t.textContent = msg; t.hidden = false;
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
function loadUsers() {
  let raw;
  try { raw = JSON.parse(localStorage.getItem(USERS_KEY)) || {}; } catch (e) { return {}; }
  /* Normalize legacy records: lowercase username keys + emails, derive role
     (an existing account on the official XTT email becomes Founder). */
  const users = {};
  for (const [key, u] of Object.entries(raw)) {
    if (!u || typeof u !== "object") continue;
    const username = String(u.username || key).trim().toLowerCase();
    users[username] = { ...u, username, email: normEmail(u.email), role: roleOf(u) };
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
  try { const u=(JSON.parse(localStorage.getItem(SESSION_KEY)) || {}).username;
    return u ? String(u).trim().toLowerCase() : null; }
  catch (e) { return null; }
}
function setSession(username) {
  if (username) localStorage.setItem(SESSION_KEY, JSON.stringify({ username, since: new Date().toISOString() }));
  else localStorage.removeItem(SESSION_KEY);
}

/* ---------- peer registry ---------- */
let peer = null;
function registryStatus(mode, detail) {
  const el = $("#registryStatus");
  if (!el) return;
  el.textContent =
    mode === "host" ? "Account registry: you are hosting it for everyone (" + detail + "). Keep this tab open." :
    mode === "client" ? "Account registry: online — connected peer-to-peer." :
    "Account registry: offline right now — retrying automatically. Accounts stored in this browser still work; others can't be checked yet.";
}
function localRecords() {
  return Object.entries(loadUsers()).map(([username, u]) => ({ username, ...u }));
}
function cacheRecord(record) {
  if (!record) return;
  const users = loadUsers();
  const username = String(record.username || "").trim().toLowerCase();
  const { username: _drop, ...rest } = record;
  users[username] = { ...rest, username, email: normEmail(rest.email), role: roleOf(rest) };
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
    if (!cur || (rec.updatedAt || 0) >= (cur.updatedAt || 0) || roleOf(rec) !== roleOf(cur))
      cacheRecord(rec);
  }
}
async function startPeer() {
  if (typeof XttAccountsPeer === "undefined") { registryStatus("offline"); return; }
  peer = new XttAccountsPeer({ onStatus: registryStatus, seedRecords: localRecords,
    onRecords: () => { importRegistryCache(); render(); } });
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
function render() {
  const username = currentUsername();
  const user = username ? loadUsers()[username] : null;
  const loggedIn = Boolean(user);
  $("#authView").hidden = loggedIn;
  $("#profileView").hidden = !loggedIn;
  $("#topRight").innerHTML = loggedIn
    ? (isFounder(user) ? '<span class="pill badge-founder">★ Founder</span>' : "") +
      '<span class="pill">@' + username + '</span><a class="pill" href="https://xtt.one/">xtt.one ↗</a>'
    : '<a class="pill" href="https://xtt.one/">xtt.one ↗</a>';
  const httpNotice = $("#httpNotice");
  if (httpNotice) httpNotice.hidden =
    !(location.protocol === "http:" && location.hostname !== "localhost");
  if (!loggedIn) return;
  const banner = $("#exportBanner");
  if (banner) banner.hidden = !(justSignedUp || !hasExported(username));
  $("#avatar").textContent = initials(user.display, username);
  $("#avatar").style.background = user.color || "#9b8cff";
  $("#profileDisplay").textContent = user.display;
  const badge = $("#profileBadge");
  if (badge) { badge.hidden = !isFounder(user);
    badge.textContent = isFounder(user) ? "★ Founder of XTT" : ""; }
  $("#profileHandle").textContent = "@" + username + (user.email ? " · " + user.email : "");
  $("#profileBio").textContent = user.bio || "";
  $("#profileBio").hidden = !user.bio;
  $("#profileSince").textContent = "Account created " +
    new Date(user.created).toLocaleDateString(undefined, { year: "numeric", month: "long", day: "numeric" }) +
    " · stored by XTT for future sign-ins";
  $("#editDisplay").value = user.display;
  $("#editEmail").value = user.email || "";
  $("#editBio").value = user.bio || "";
  $("#editColor").value = user.color || "#9b8cff";
  $("#deleteConfirm").value = "";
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
$("#signupForm").addEventListener("submit", async (e) => {
  e.preventDefault();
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
    username, display, email, role: roleOf({ email }), bio: "", color: "#9b8cff",
    created: new Date().toISOString(), updatedAt: Date.now(),
    salt, hash: await hashPassword(pass, salt),
  };
  await peerReady;
  if (peer && peer.online) {
    const reply = await peer.request({ type: "register", record }).catch(() => null);
    if (reply && !reply.ok)
      return showError("signupError", reply.error === "username-taken"
        ? "That username is taken on the XTT registry. Log in, or pick another."
        : reply.error === "email-taken" ? "That email is already registered."
        : "Registry rejected the signup (" + reply.error + ").");
    if (reply && reply.ok) cacheRecord(reply.record);
    else cacheRecord(record);
  } else {
    if (loadUsers()[username])
      return showError("signupError", "That username is already registered. Log in, or pick another.");
    cacheRecord(record);
  }
  setSession(username);
  justSignedUp = true;
  e.target.reset();
  render();
  toast(isFounder(record) ? "Welcome, Founder ★ Export your account file above."
    : "Welcome to XTT, " + display + " ✓ Export your account file above.");
});

/* ---------- login / logout ---------- */
$("#loginForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  showError("loginError", "");
  const identifier = $("#loginUser").value.trim().toLowerCase();
  const pass = $("#loginPass").value;
  const btn = $("#loginBtn");
  if (btn) { btn.disabled = true; btn.textContent = "Checking registry…"; }
  try {
    await peerReady;
    /* Registry offline at page load doesn't mean offline now: re-run
       host election once before deciding we can't check the account. */
    if (peer && !peer.online) await peer.retryNow(6000).catch(() => "offline");
    importRegistryCache();
    /* Three different "not found" situations, three different messages:
       - registry answered, doesn't know it (fresh host / created on
         another address or while no host was online)
       - registry unreachable, can't check at all
       - wrong password
       None of them proves the account doesn't exist. */
    let registryState = peer && peer.online ? "unreachable" : "offline";
    let username = null, user = null;
    if (peer && peer.online) {
      const saltReply = await peer.request({ type: "get-salt", identifier }).catch(() => null);
      if (saltReply && saltReply.ok) {
        registryState = "answered";
        username = saltReply.username;
        const hash = await hashPassword(pass, saltReply.salt);
        const reply = await peer.request({ type: "login", identifier, username, hash }).catch(() => null);
        if (reply && reply.ok) { cacheRecord(reply.record); username = reply.record.username; user = loadUsers()[username]; }
        else if (reply && reply.error === "wrong-password")
          return showError("loginError", "Wrong password for that account.");
        else registryState = "unreachable";
      } else if (saltReply && saltReply.error === "no-such-user") {
        registryState = "answered-unknown";
      }
    }
    if (!user) {
      const found = findLocalAccount(identifier);
      if (!found) {
        const recover = " If you created it on the old http:// address, open " +
          "http://accounts.xtt.one/?stay=http in this same browser, export your " +
          "account file there, then import it in the recovery box below.";
        return showError("loginError",
          registryState === "answered-unknown"
            ? "The registry answered but doesn't know this account yet. That doesn't " +
              "mean it doesn't exist — it may have been created on another address " +
              "(http vs https), browser or device, or while no registry host was " +
              "online." + recover
            : "Couldn't reach the account registry, and no copy of this account is " +
              "stored in this browser at this address — so it can't be checked right " +
              "now. That doesn't mean it doesn't exist. Retry in a moment (keep the " +
              "tab where you created it open), or recover it below." + recover);
      }
      username = found.username; user = found.user;
      if (!(await verify(user, pass)))
        return showError("loginError", "Wrong password for that account.");
      /* Stored account + registry online: publish it for sign-ins on other devices. */
      if (peer && peer.online)
        peer.request({ type: "sync-push", records: [{ username, ...user }] }).catch(() => {});
    }
    setSession(username);
    e.target.reset();
    render();
    toast(isFounder(user) ? "Welcome back, Founder ★" : "Welcome back, " + user.display + " ✓");
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = "Log in"; }
  }
});
$("#logoutBtn").addEventListener("click", () => {
  setSession(null); render(); toast("Logged out");
});

/* ---------- edit profile ---------- */
$("#editForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  showError("editError", "");
  const username = currentUsername();
  const users = loadUsers();
  if (!users[username]) return;
  const display = $("#editDisplay").value.trim();
  if (!display) return showError("editError", "Display name can't be empty.");
  Object.assign(users[username], {
    display,
    email: normEmail($("#editEmail").value),
    bio: $("#editBio").value.trim(),
    color: $("#editColor").value,
  });
  users[username].role = roleOf(users[username]);
  users[username].updatedAt = Date.now();
  saveUsers(users);
  render();
  if (peer && peer.online) {
    const u = users[username];
    peer.request({ type: "update-profile", username, proof: u.hash,
      patch: { display: u.display, email: u.email, bio: u.bio, color: u.color } })
      .then((r) => { if (r && r.ok) cacheRecord(r.record); })
      .catch(() => {});
  }
  toast("Profile saved ✓");
});

/* ---------- change password ---------- */
$("#passForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  showError("passError", "");
  const username = currentUsername();
  const users = loadUsers();
  const user = users[username];
  if (!user) return;
  if (!(await verify(user, $("#passCurrent").value)))
    return showError("passError", "Current password is wrong.");
  const next = $("#passNew").value;
  if (next.length < 8) return showError("passError", "New password needs at least 8 characters.");
  if (next !== $("#passNew2").value) return showError("passError", "New passwords don't match.");
  const oldHash = user.hash;
  user.salt = newSalt();
  user.hash = await hashPassword(next, user.salt);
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
    users[username] = data.account;
    saveUsers(users);
    setSession(null);
    render();
    showTab("login");
    $("#loginUser").value = username;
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

/* ---------- init ---------- */
render();
