# Serving the page that unlocks a vault

open.vault protects what is stored. It can't protect the page that uses it:
while a vault is unlocked, any script running in that page can use its
keys, and whoever sends the page's JavaScript can send something else.
Neither can be closed from inside a web page. This is how to make both as
small as they will go, and what is left when you have.

## Give it its own origin

Serve the page that unlocks the vault from an origin that serves nothing
else, such as `vault.example.com` beside `app.example.com`.

Browsers keep one origin's scripts out of another's memory and storage. A
scripting flaw anywhere else in your app then runs in a different origin,
and can't reach the unlocked keys or the stored checkpoint. On a shared
origin, every page of the app is part of what you are trusting.

Keep that origin small: the vault page, its own script and style, and
open.vault. No analytics, no chat widget, no fonts or scripts from another
site, no user-supplied HTML.

## Send these headers with it

```text
Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self';
  img-src 'self'; font-src 'self'; connect-src https://api.example.com;
  base-uri 'none'; form-action 'none'; frame-ancestors 'none';
  require-trusted-types-for 'script'; trusted-types 'none'
Cross-Origin-Opener-Policy: same-origin
Referrer-Policy: no-referrer
X-Content-Type-Options: nosniff
```

- `script-src 'self'` with no `'unsafe-inline'` and no `'unsafe-eval'`: only
  files from this origin run.
- `connect-src` names the one place the page may send anything: your API.
  Injected script that can't run is the first line; this is the second, so
  what does run has nowhere else to send what it reads.
- `require-trusted-types-for 'script'` makes the browser refuse a string
  handed to `innerHTML` and the like, which is how most injected script
  gets in. `trusted-types 'none'` says the page defines no exceptions.
  Write to the page with `textContent` and DOM methods. A browser that
  doesn't know these two directives ignores them.
- `frame-ancestors 'none'` stops another site framing the page. It only
  works as a header; in a `<meta>` tag it is ignored.

A static host that can't set headers can carry most of the policy in a
`<meta http-equiv="Content-Security-Policy">` tag, as this project's own
landing page does.

## Serve it from somewhere other than the app server

If the server that stores the sealed data also sends the JavaScript, then
taking over that one server is enough: it serves a page that sends the
passphrase home. Split them.

- Build the vault page as static files, with open.vault copied in at a
  pinned commit.
- Deploy those files from the repository to a static host. The app server
  never touches them.
- On the API, allow that one origin by name in
  `Access-Control-Allow-Origin`, never `*`.

Now someone who takes over the app server gets ciphertext and can't change
the page. What you trust has moved, not gone: it is the static host and
whoever can deploy to it. Protect the branch it deploys from, require a
review to change it, and use two-factor sign-in on every account that can
push.

To stop trusting a server for the code at all, the code has to stop
arriving fresh on every visit: an installed desktop app, or a browser
extension, built from a commit you can name.

## Lock when nobody is there

```js
const guard = lockWhenIdle({ lock: [identity, vault], afterMs: 5 * 60_000, onLock: showLockedScreen });
document.addEventListener("keydown", guard.touch);
document.addEventListener("pointerdown", guard.touch);
```

Keys that are locked can't be used by anything. `lockWhenIdle` locks after
the idle time, and when the page is put away, so a page brought back from
the browser's history has none. Give people a lock button as well
(`guard.lockNow`).

## What is left

- **A browser extension** with access to the page can read and change it.
  No header stops that. People who hold real secrets should use a browser
  profile with no extensions for this.
- **The device itself.** Malware on the computer, or someone at an unlocked
  screen within the idle time.
- **A flaw in the vault page's own code.** The policy above removes the
  common ways in. It does not make the page correct.
- **The static host and the deploy account**, as above.
