import assert from "node:assert/strict";
import { before, test } from "node:test";
import { createIdentity, createVault, lockWhenIdle, seal, VaultError } from "../src/index.js";

/** @param {string} code */
const refused = (code) => (/** @type {unknown} */ error) => error instanceof VaultError && error.code === code;
/** @type {Awaited<ReturnType<typeof createIdentity>>["record"]} */
let record;
/** @type {string} */
let passphrase;

before(async () => {
  passphrase = "harbor lantern quartz meadow";
  record = (await createIdentity({ memberId: "idle", passphrase })).record;
});

/** A fresh unlocked identity and vault each time, since locking is final. */
async function unlocked() {
  const { unlockIdentity } = await import("../src/index.js");
  const identity = await unlockIdentity(record, { passphrase });
  const { vault } = await createVault({ vaultId: "idle", identity });
  return { identity, vault };
}

test("locks after the idle time, once, and tells the app", async (t) => {
  const { identity, vault } = await unlocked();
  t.mock.timers.enable({ apis: ["setTimeout"] });
  let told = 0;
  const guard = lockWhenIdle({ lock: [identity, vault], afterMs: 60_000, onLock: () => (told += 1) });
  assert.equal(guard.active, true);
  t.mock.timers.tick(59_999);
  assert.equal(vault.locked, false);
  assert.equal(told, 0);
  t.mock.timers.tick(1);
  assert.equal(identity.locked, true);
  assert.equal(vault.locked, true);
  assert.equal(told, 1);
  assert.equal(guard.active, false);
  await assert.rejects(seal(vault, { id: "a", version: 1, value: 1 }), refused("locked"));
  // Nothing more happens afterwards.
  guard.touch();
  guard.lockNow();
  t.mock.timers.tick(120_000);
  assert.equal(told, 1);
});

test("a touch starts the wait again", async (t) => {
  const { identity, vault } = await unlocked();
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const guard = lockWhenIdle({ lock: [identity, vault], afterMs: 10_000 });
  for (let i = 0; i < 5; i += 1) {
    t.mock.timers.tick(9_000);
    guard.touch();
  }
  assert.equal(vault.locked, false);
  t.mock.timers.tick(9_999);
  assert.equal(vault.locked, false);
  t.mock.timers.tick(1);
  assert.equal(vault.locked, true);
  assert.equal(identity.locked, true);
});

test("lockNow locks at once; stop calls it off without locking", async (t) => {
  const first = await unlocked();
  t.mock.timers.enable({ apis: ["setTimeout"] });
  let told = 0;
  const guard = lockWhenIdle({ lock: [first.vault], afterMs: 5_000, onLock: () => (told += 1) });
  guard.lockNow();
  assert.equal(first.vault.locked, true);
  assert.equal(first.identity.locked, false); // not listed, so not locked
  assert.equal(told, 1);

  const second = await unlocked();
  const stopped = lockWhenIdle({ lock: [second.identity, second.vault], afterMs: 5_000, onLock: () => (told += 1) });
  stopped.stop();
  assert.equal(stopped.active, false);
  t.mock.timers.tick(60_000);
  stopped.lockNow();
  assert.equal(second.vault.locked, false);
  assert.equal(second.identity.locked, false);
  assert.equal(told, 1);
});

test("in a page, putting the page away locks, unless told not to", async (t) => {
  /** @type {Map<string, Set<() => void>>} */
  const listeners = new Map();
  const page = /** @type {any} */ (globalThis);
  assert.equal(typeof page.addEventListener, "undefined", "this test stands in for a browser");
  page.addEventListener = (/** @type {string} */ type, /** @type {() => void} */ fn) => listeners.set(type, (listeners.get(type) ?? new Set()).add(fn));
  page.removeEventListener = (/** @type {string} */ type, /** @type {() => void} */ fn) => listeners.get(type)?.delete(fn);
  t.after(() => {
    delete page.addEventListener;
    delete page.removeEventListener;
  });
  const fire = () => [...(listeners.get("pagehide") ?? [])].forEach((fn) => fn());
  t.mock.timers.enable({ apis: ["setTimeout"] });

  const hidden = await unlocked();
  lockWhenIdle({ lock: [hidden.identity, hidden.vault], afterMs: 60_000 });
  assert.equal(listeners.get("pagehide")?.size, 1);
  fire();
  assert.equal(hidden.vault.locked, true);
  assert.equal(hidden.identity.locked, true);
  assert.equal(listeners.get("pagehide")?.size, 0);

  const kept = await unlocked();
  lockWhenIdle({ lock: [kept.vault], afterMs: 60_000, onPageHide: false });
  assert.equal(listeners.get("pagehide")?.size, 0);
  const stopped = await unlocked();
  lockWhenIdle({ lock: [stopped.vault], afterMs: 60_000 }).stop();
  fire();
  assert.equal(kept.vault.locked, false);
  assert.equal(stopped.vault.locked, false);
  assert.equal(listeners.get("pagehide")?.size, 0);
});

test("what it won't take", async () => {
  const { identity, vault } = await unlocked();
  const bad = [undefined, {}, { lock: [], afterMs: 5000 }, { lock: [identity, {}], afterMs: 5000 }, { lock: [{ lock() {} }], afterMs: 5000 }, { lock: identity, afterMs: 5000 }, { lock: [vault] }, { lock: [vault], afterMs: 999 }, { lock: [vault], afterMs: 1500.5 }, { lock: [vault], afterMs: "5000" }, { lock: [vault], afterMs: 24 * 60 * 60 * 1000 + 1 }, { lock: [vault], afterMs: 5000, onLock: "lock" }];
  for (const input of bad) assert.throws(() => lockWhenIdle(/** @type {any} */ (input)), refused("invalid-argument"), JSON.stringify(input));
  assert.equal(vault.locked, false);
});
