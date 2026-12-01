// Locks identities and vaults when nobody has used them for a while, and
// when the page is put away. Unlocked keys can be used by any script that
// runs in the page, so the less time they spend unlocked the better.
//
// The library can't see the person, so the app says when they did
// something: call `touch()` from its own handlers. Nothing here listens to
// the keyboard or the mouse.
import { refuse } from "./errors.js";
import { Identity } from "./identity.js";
import { Vault } from "./vault.js";

const MIN_IDLE_MS = 1000;
const MAX_IDLE_MS = 24 * 60 * 60 * 1000;

/**
 * Starts a timer that locks everything in `lock` once `afterMs` has gone
 * by without a `touch()`. In a browser it also locks when the page is
 * hidden for good or put in the back-forward cache (`pagehide`), unless
 * `onPageHide` is false. `onLock` is called once, after locking, so the
 * app can clear its screen.
 *
 * Answers `touch()` to say the person is still there, `lockNow()` for a
 * lock button, and `stop()` to call the timer off without locking.
 * Locking is final for those objects: unlock again from the stored
 * records, and start a new timer for what that gives you.
 * @param {{ lock: readonly (Identity | Vault)[], afterMs: number, onLock?: () => void, onPageHide?: boolean }} input
 * @returns {{ touch(): void, lockNow(): void, stop(): void, readonly active: boolean }}
 */
export function lockWhenIdle(input) {
  const targets = Array.isArray(input?.lock) ? [...input.lock] : [];
  if (targets.length === 0 || !targets.every((one) => one instanceof Identity || one instanceof Vault)) return refuse("invalid-argument", "List the identities and vaults to lock.");
  const afterMs = input.afterMs;
  if (typeof afterMs !== "number" || !Number.isSafeInteger(afterMs) || afterMs < MIN_IDLE_MS || afterMs > MAX_IDLE_MS) return refuse("invalid-argument", `The idle time must be a whole number of milliseconds from ${MIN_IDLE_MS} to ${MAX_IDLE_MS}.`);
  const onLock = input.onLock;
  if (onLock !== undefined && typeof onLock !== "function") return refuse("invalid-argument", "onLock must be a function.");
  const page = input.onPageHide !== false && typeof globalThis.addEventListener === "function" ? globalThis : null;

  let active = true;
  /** @type {ReturnType<typeof setTimeout> | undefined} */
  let timer;
  const finish = () => {
    active = false;
    clearTimeout(timer);
    page?.removeEventListener("pagehide", lockNow);
  };
  function lockNow() {
    if (!active) return;
    finish();
    for (const one of targets) one.lock();
    onLock?.();
  }
  function touch() {
    if (!active) return;
    clearTimeout(timer);
    timer = setTimeout(lockNow, afterMs);
    // Under Node, don't keep the process alive just to lock.
    if (typeof timer === "object" && typeof timer.unref === "function") timer.unref();
  }
  page?.addEventListener("pagehide", lockNow);
  touch();
  return Object.freeze({
    touch,
    lockNow,
    stop: finish,
    get active() {
      return active;
    },
  });
}
