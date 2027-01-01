# XTT Account — accounts.xtt.one

Free XTT Account signup / login. Static site, XTT style (black + Classic XTT
Grey `#191919`, plain transparent logo top-left, violet accent, shine
headline). No profanity on the page.

## How it works: PeerJS registry (like Paper Clash multiplayer)

**XTT stores account information for future sign-ins** — that's how accounts work. Currently `assets/js/xtt-accounts-peer.js` runs a
host-election: the first visitor online claims the PeerJS id
`xtt-accounts-registry-v1` and hosts the account registry; everyone else
connects to that host over a data connection to register / log in / sync
profile. Records are gossiped to connected clients and cached in each
browser (`xttaccounts.registryCache.v1`), so when a host tab closes the next
visitor takes over seeded from its cache. If nobody is hosting, accounts work
in the stored registry cache and sync up when a registry is reachable, until a dedicated XTT account backend takes over. The offline/private promise belongs to XTTCHAT, not XTT Accounts.

Honest limits, also stated on the page: the registry exists only while a
host tab is open; the host sees salts + PBKDF2 hashes + profiles (plain
passwords are never sent — login sends the client-computed hash); whoever
claims the id first hosts it. Don't reuse an important password.

Local storage:

- Users in `localStorage` key `xttaccounts.users.v1`
  (`{ username: { display, email, bio, color, created, salt, hash } }`)
- Session in `xttaccounts.session.v1`
- Passwords: salted (16 random bytes) + **PBKDF2-HMAC-SHA-256, 120,000
  iterations** via WebCrypto. Plain passwords are never stored or sent.
- Usernames/emails are unique on the registry while it is online.
  Export/import remains an extra backup bridge.

## Features

- Sign up (display name, username, optional email, password + confirm)
- Log in / log out, session persists in the browser
- Profile: initials avatar with editable color, display name, @handle, bio,
  member-since date, links to the XTT family
- Edit profile, change password (current password required, re-salted)
- **Export account file** (`<username>.xttaccount.json`, format
  `xttaccount` v1 — contains profile + salted hash; treat like a password)
- **Import account file** on the auth screen and in profile (asks before
  replacing an existing same-username account; requires login afterwards)
- Delete account (type username + confirm; removes the stored account)
- **Recovery box on the login screen** ("Account created on another
  address?"): `http://` and `https://` localStorage are separate origins,
  so an account created on HTTP is invisible on HTTPS until it syncs
  through the registry or is moved by file. Forced HTTPS redirect has a
  recovery bypass — `http://accounts.xtt.one/?stay=http` stays on the HTTP
  origin so the account can be exported there and imported on HTTPS.
  Sign-in errors distinguish registry-offline (can't check) from
  registry-answered-but-doesn't-know-it (fresh host / other origin) from
  wrong password; neither "not found" state claims the account is gone.
  Registry election retries automatically (host leaves, network returns,
  sign-in attempt). After signup, an export prompt stays until the account
  file has been exported once.

## Files

- `index.html` — auth + profile views in one page
- `assets/css/main.css`, `assets/js/app.js` (`?v=11` cache-bust)
- `assets/img/xtt-logo-transparent.png` — canonical transparent logo
- `404.html` — real 404
- `CNAME` — `accounts.xtt.one`

## DNS / hosting setup (Milán's steps)

Same pattern as docs / download / search:

1. Create a public GitHub repo (suggested name: `xttaccounts`) and push
   these files to `main` (root).
2. Repo **Settings → Pages**: deploy from branch `main`, folder `/ (root)`.
3. Pages **Custom domain**: `accounts.xtt.one` (the `CNAME` file already
   contains it).
4. In GoDaddy DNS for `xtt.one`, add:
   - **Type:** `CNAME` · **Name:** `accounts` · **Value:** `zlx-studios.github.io`
   - TTL default. No `https://`, no trailing slash, no trailing dot.
5. Wait for DNS + certificate, then open `https://accounts.xtt.one/`.
   (Certificate issued 2026-12-31; pages force HTTPS, with the
   `?stay=http` recovery bypass above. Signup also works on HTTP via the
   pure-JS PBKDF2 fallback.)

One custom domain per Pages repo, so this needs its own repo.

## Local test

```sh
cd xttaccounts-repo
python3 -m http.server 8000
# open http://localhost:8000/
```

## Update: authorize sign-in page
- Sign-in is its own page: `accounts.xtt.one/authorize/?id=#ID%/[account]/account.select` (literal format; search+hash recombined, encoded forms accepted).
- White, light-only company-style page (forced light even in device dark mode). Only shown when a registered account is stored/signed in on this device: click the account — no password prompt — then a validating loading screen confirms the stored session/record internally and redirects with `?xuid=`. Registry gossip alone never grants sign-in.
- No account detected → redirect to `/?signup=1&msg=...` with message, signup tab open.
- Developer sign-in uses `#DEVELOPER%` and returns to developer.xtt.one with a 30-minute proof (timestamp generated at redirect, after the validating screen).
- Cache `?v=13`.

## Update: XUID redirect
- Every account has a stable XUID (XTT Unique User Identifier, e.g. `xauth-7K3QX9A2MZ4P`), generated at signup and stored in the account record; its suffix never changes (profile/password/sync preserve it). Legacy accounts get a deterministic derived XUID, then stored.
- After authorize sign-in, the redirect target ends with `/?xuid=<XUID>` — `https://developer.xtt.one/?xuid=xauth-…#authorize/…` for Developer, `/?xuid=xauth-…` for Accounts. Existing legacy `XTT-…` XUIDs migrate to `xauth-…` with the same suffix on read/sync.
- XUID is **never shown in the UI** (account select shows display name, then username/email; profile likewise) — it only appears in the `?xuid=` redirect URL.
- Sessions never expire by date/year: the stored `since` is informational only, so a 2026 session stays valid in 2027+.

## Update: minimalist auth pages
- Sign-in/register (`index.html`) and authorize have **no top bar**: white, light-only, one centered card (logo, title, tabs/forms), almost no copy. The old registry wall-of-text is a tiny status line under the card; account recovery is a collapsed "Can't sign in?" section keeping the import-file flow. Profile view shares the white style.
- Cache `?v=13`.

## Session cookie (cross-subdomain)

Sign-in (signup, authorize, recovery) sets `xtt_session` with
`Domain=.xtt.one; Path=/; Max-Age=2592000; SameSite=Lax; Secure` (30 days).
Value is base64url JSON `{username,xuid,display,email,color,created,iat,exp,proof}`
— no password, salt or hash. Every XTT subdomain can read it, so
developer.xtt.one logs in from the cookie alone with no PeerJS registry
sync; Accounts itself restores the session from it if localStorage was
cleared. Logout/delete clear it. `proof` is an integrity check, not
server-verified auth (no server secret exists yet).

## Update: Sign in with Google

- "Sign in with Google" on the auth card (and `?provider=google`, used by
  Paper Clash's popup with `&return=popup`) runs the OpenID Connect
  implicit `id_token` flow for client
  `35711238290-slekpkt4i8bfol4offfovsndt77uud9v.apps.googleusercontent.com`
  (public ID, no secret in the static site). Google redirects back to
  `https://accounts.xtt.one/`; the token is stripped from the URL,
  RS256-verified against Google's JWKS, and iss/aud/exp/nonce/state are
  checked before anything is trusted.
- Verified email links to the existing XTT Account on that email, or
  creates one with the username derived from the email local part
  (collisions get a short suffix), Google display name/picture, a random
  unknown password hash (record stays registry-valid; sign-in is via
  Google) and a stable XUID derived from the Google subject.
- Sets the normal `xtt_session` cookie (`Domain=.xtt.one`), so Paper
  Clash / Developer / every subdomain see the sign-in immediately.
- Google Cloud console requirements for this client: authorized
  redirect URI `https://accounts.xtt.one/` and authorized JavaScript
  origin `https://accounts.xtt.one`.
- Cache `?v=14`.
