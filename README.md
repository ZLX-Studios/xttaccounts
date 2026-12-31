# XTT Account — accounts.xtt.one

Free XTT Account signup / login. Static site, XTT style (black + Classic XTT
Grey `#191919`, plain transparent logo top-left, violet accent, shine
headline). No profanity on the page.

## Honest status: local-only

There is **no account server yet**, and the page says so up front. Accounts
are created and stored **in the visitor's browser only**:

- Users in `localStorage` key `xttaccounts.users.v1`
  (`{ username: { display, email, bio, color, created, salt, hash } }`)
- Session in `xttaccounts.session.v1`
- Passwords: salted (16 random bytes) + **PBKDF2-HMAC-SHA-256, 120,000
  iterations** via WebCrypto. Plain passwords are never stored or sent.
- An account does not follow you to another browser/device — export/import
  is the bridge until a backend exists. Usernames are only unique per
  browser for now; a backend will need a real uniqueness check and a
  migration path (the export format is versioned for exactly that).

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
- Delete account (type username + confirm; no server copy to recover)

## Files

- `index.html` — auth + profile views in one page
- `assets/css/main.css`, `assets/js/app.js` (`?v=1` cache-bust)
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
   (WebCrypto needs a secure context — HTTPS or localhost.)

One custom domain per Pages repo, so this needs its own repo.

## Local test

```sh
cd xttaccounts-repo
python3 -m http.server 8000
# open http://localhost:8000/
```
