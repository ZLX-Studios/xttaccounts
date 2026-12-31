"use strict";
/* XTT Account — PeerJS registry (like Paper Clash multiplayer) + local fallback.
   First visitor online hosts "xtt-accounts-registry-v1"; others connect to it.
   Passwords are salted + PBKDF2-hashed here; plain passwords are never sent.
   When no registry is reachable, accounts live in this browser and sync later. */

const $ = (s) => document.querySelector(s);
const USERS_KEY = "xttaccounts.users.v1";
const SESSION_KEY = "xttaccounts.session.v1";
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
function loadUsers() {
  try { return JSON.parse(localStorage.getItem(USERS_KEY)) || {}; } catch (e) { return {}; }
}
function saveUsers(users) { localStorage.setItem(USERS_KEY, JSON.stringify(users)); }
function currentUsername() {
  try { return (JSON.parse(localStorage.getItem(SESSION_KEY)) || {}).username || null; }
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
    "Account registry: offline right now — local mode, will sync when a host appears.";
}
function localRecords() {
  return Object.entries(loadUsers()).map(([username, u]) => ({ username, ...u }));
}
function cacheRecord(record) {
  if (!record) return;
  const users = loadUsers();
  const { username, ...rest } = record;
  users[username] = rest;
  saveUsers(users);
}
async function startPeer() {
  if (typeof XttAccountsPeer === "undefined") { registryStatus("offline"); return; }
  peer = new XttAccountsPeer({ onStatus: registryStatus, seedRecords: localRecords,
    onRecords: () => render() });
  await peer.start();
  /* Push any local-only accounts up so they exist on the registry too. */
  if (peer.online) {
    const mine = localRecords();
    if (mine.length) peer.request({ type: "sync-push", records: mine }).catch(() => {});
  }
}
const peerReady = startPeer();

/* ---------- password hashing (PBKDF2) ---------- */
const enc = new TextEncoder();
const toB64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
const fromB64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
async function hashPassword(password, saltB64) {
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: fromB64(saltB64), iterations: ITERATIONS }, key, 256);
  return toB64(bits);
}
function newSalt() { return toB64(crypto.getRandomValues(new Uint8Array(16))); }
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
    ? '<span class="pill">@' + username + '</span><a class="pill" href="https://xtt.one/">xtt.one ↗</a>'
    : '<a class="pill" href="https://xtt.one/">xtt.one ↗</a>';
  if (!loggedIn) return;
  $("#avatar").textContent = initials(user.display, username);
  $("#avatar").style.background = user.color || "#9b8cff";
  $("#profileDisplay").textContent = user.display;
  $("#profileHandle").textContent = "@" + username + (user.email ? " · " + user.email : "");
  $("#profileBio").textContent = user.bio || "";
  $("#profileBio").hidden = !user.bio;
  $("#profileSince").textContent = "Account created " +
    new Date(user.created).toLocaleDateString(undefined, { year: "numeric", month: "long", day: "numeric" }) +
    " · stored in this browser";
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
  const email = $("#suEmail").value.trim();
  const pass = $("#suPass").value;
  if (!/^[a-z0-9_.\-]{3,32}$/.test(username))
    return showError("signupError", "Username must be 3–32 characters: letters, numbers, _ . -");
  if (pass.length < 8) return showError("signupError", "Password needs at least 8 characters.");
  if (pass !== $("#suPass2").value) return showError("signupError", "Passwords don't match.");
  const salt = newSalt();
  const record = {
    username, display, email, bio: "", color: "#9b8cff",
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
      return showError("signupError", "That username already exists in this browser. Log in, or pick another.");
    cacheRecord(record);
  }
  setSession(username);
  e.target.reset();
  render();
  toast("Welcome to XTT, " + display + " ✓ Export a backup below.");
});

/* ---------- login / logout ---------- */
$("#loginForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  showError("loginError", "");
  const username = normUser($("#loginUser").value);
  const pass = $("#loginPass").value;
  await peerReady;
  let user = null;
  if (peer && peer.online) {
    const saltReply = await peer.request({ type: "get-salt", username }).catch(() => null);
    if (saltReply && saltReply.ok) {
      const hash = await hashPassword(pass, saltReply.salt);
      const reply = await peer.request({ type: "login", username, hash }).catch(() => null);
      if (reply && reply.ok) { cacheRecord(reply.record); user = loadUsers()[username]; }
      else if (reply && reply.error === "wrong-password")
        return showError("loginError", "Wrong password.");
    }
  }
  if (!user) {
    user = loadUsers()[username];
    if (!user)
      return showError("loginError", peer && peer.online
        ? "No account with that username on the registry or in this browser. Sign up free."
        : "Registry offline and no account with that username in this browser. Sign up, or import your account file.");
    if (!(await verify(user, pass)))
      return showError("loginError", "Wrong password.");
    /* Local-only account + registry now online: publish it for other devices. */
    if (peer && peer.online)
      peer.request({ type: "sync-push", records: [{ username, ...user }] }).catch(() => {});
  }
  setSession(username);
  e.target.reset();
  render();
  toast("Welcome back, " + user.display + " ✓");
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
    email: $("#editEmail").value.trim(),
    bio: $("#editBio").value.trim(),
    color: $("#editColor").value,
  });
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
$("#exportBtn").addEventListener("click", () => {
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
  toast("Account file exported — keep it safe");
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
        !confirm("An account @" + username + " already exists in this browser. Replace it with the imported one?"))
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
  if (!confirm("Delete @" + username + " from this browser permanently? There is no server copy.")) return;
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
