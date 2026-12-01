// The manifest and checkpoint: what stops a server serving an older state
// of the vault as the current one.
import assert from "node:assert/strict";
import { before, test } from "node:test";
import { checkpointCode, createIdentity, createVault, grantAccess, Manifest, open, openManifest, openVault, rotateVault, seal, updateManifest, VaultError } from "../src/index.js";

const PASSPHRASE = "harbor lantern quartz meadow";
/** @param {string} code */
const refused = (code) => (/** @type {unknown} */ error) => error instanceof VaultError && error.code === code;
/** @template T @param {T} value @returns {T} */
const copy = (value) => JSON.parse(JSON.stringify(value));
/** @param {string} text */
const flip = (text) => (text[0] === "A" ? "B" : "A") + text.slice(1);

/** @type {import("../src/index.js").Identity} */
let mikey;
/** @type {import("../src/index.js").Identity} */
let jayanti;
/** @type {import("../src/index.js").Vault} */
let vault;

before(async () => {
  [mikey, jayanti] = (await Promise.all(["mikey", "jayanti"].map((memberId) => createIdentity({ memberId, passphrase: PASSPHRASE })))).map((one) => one.identity);
  vault = (await createVault({ vaultId: "potomac", identity: mikey })).vault;
});

test("a first manifest: sealed, lists what was set, and opens again", async () => {
  const { sealed, manifest } = await updateManifest(vault, null, { set: { "api-key": 1, "db-url": 4 } });
  assert.deepEqual(Object.keys(sealed).sort(), ["ct", "epoch", "nonce", "salt", "serial", "type", "v", "vaultId"]);
  assert.equal(sealed.type, "manifest");
  assert.equal(sealed.serial, 1);
  assert.equal(sealed.epoch, 1);
  // The listing is sealed, not readable in what's stored.
  assert.ok(!JSON.stringify(sealed).includes("api-key"));
  assert.ok(manifest instanceof Manifest);
  assert.deepEqual(Object.keys(manifest).sort(), ["digest", "epoch", "serial", "vaultId"]);
  assert.equal(manifest.size, 2);
  assert.deepEqual(manifest.ids(), ["api-key", "db-url"]);
  assert.equal(manifest.versionOf("db-url"), 4);
  assert.equal(manifest.versionOf("missing"), undefined);
  assert.match(manifest.digest, /^[A-Za-z0-9_-]{43}$/);
  assert.deepEqual(manifest.checkpoint, { v: 1, type: "checkpoint", vaultId: "potomac", epoch: 1, serial: 1, digest: manifest.digest });
  // A checkpoint is plain JSON, for the app to store.
  assert.deepEqual(copy(manifest.checkpoint), manifest.checkpoint);

  const opened = await openManifest(vault, copy(sealed), { checkpoint: null });
  assert.equal(opened.serial, 1);
  // Whoever opens the stored manifest gets the same checkpoint as whoever made it.
  assert.deepEqual(opened.checkpoint, manifest.checkpoint);
  assert.deepEqual(opened.ids(), ["api-key", "db-url"]);
  assert.equal(opened.versionOf("api-key"), 1);
  // And against its own checkpoint: the same manifest is not "older".
  assert.equal((await openManifest(vault, sealed, { checkpoint: manifest.checkpoint })).serial, 1);
  // An empty vault can have a manifest too.
  const empty = await updateManifest(vault, null);
  assert.equal(empty.manifest.size, 0);
  assert.equal((await openManifest(vault, empty.sealed, { checkpoint: null })).size, 0);
});

test("the checkpoint must be given, even when there is none", async () => {
  const { sealed } = await updateManifest(vault, null, { set: { a: 1 } });
  for (const expect of [undefined, {}, { checkpoint: undefined }]) await assert.rejects(openManifest(vault, sealed, /** @type {any} */ (expect)), refused("invalid-argument"));
  await assert.rejects(updateManifest(vault, /** @type {any} */ (undefined), { set: { a: 1 } }), refused("invalid-argument"));
});

test("a server can't serve an older manifest to a device that saw a newer one", async () => {
  const first = await updateManifest(vault, null, { set: { secret: 1 } });
  const second = await updateManifest(vault, first.manifest, { set: { secret: 2 } });
  const third = await updateManifest(vault, second.manifest, { remove: ["secret"] });
  assert.deepEqual([first, second, third].map((one) => one.sealed.serial), [1, 2, 3]);

  const checkpoint = second.manifest.checkpoint;
  await assert.rejects(openManifest(vault, first.sealed, { checkpoint }), refused("rolled-back"));
  assert.equal((await openManifest(vault, second.sealed, { checkpoint })).serial, 2);
  assert.equal((await openManifest(vault, third.sealed, { checkpoint })).serial, 3);
  // Relabelling the old manifest with a newer serial doesn't help: the serial is bound in.
  await assert.rejects(openManifest(vault, { ...first.sealed, serial: 3 }, { checkpoint }), refused("open-failed"));
  // A device with no checkpoint takes what it is given. That is the stated limit.
  assert.equal((await openManifest(vault, first.sealed, { checkpoint: null })).serial, 1);
});

test("an older copy of an item, a removed item and an unlisted one are refused", async () => {
  const v1 = await seal(vault, { id: "secret", version: 1, value: "old password" });
  const v2 = await seal(vault, { id: "secret", version: 2, value: "new password" });
  const gone = await seal(vault, { id: "gone", version: 1, value: "deleted" });
  const first = await updateManifest(vault, null, { set: { secret: 1, gone: 1 } });
  const second = await updateManifest(vault, first.manifest, { set: { secret: 2 }, remove: ["gone"] });
  const manifest = await openManifest(vault, second.sealed, { checkpoint: first.manifest.checkpoint });

  assert.equal(await open(vault, v2, { id: "secret", manifest }), "new password");
  // Without the manifest the old copy is genuine and opens. With it, it doesn't.
  assert.equal(await open(vault, v1, { id: "secret" }), "old password");
  await assert.rejects(open(vault, v1, { id: "secret", manifest }), refused("rolled-back"));
  // A deleted item can't be brought back.
  await assert.rejects(open(vault, gone, { id: "gone", manifest }), refused("wrong-record"));
  // An item the manifest has never heard of.
  const stray = await seal(vault, { id: "stray", version: 1, value: "x" });
  await assert.rejects(open(vault, stray, { id: "stray", manifest }), refused("wrong-record"));
  // An item ahead of the manifest: the manifest in hand is stale.
  await assert.rejects(open(vault, v2, { id: "secret", manifest: first.manifest }), refused("wrong-record"));
  // Relabelling the old copy as the listed version doesn't open either.
  await assert.rejects(open(vault, { ...v1, version: 2 }, { id: "secret", manifest }), refused("open-failed"));
  // The manifest's ids say what the server should have returned, so a withheld item shows.
  assert.deepEqual(manifest.ids(), ["secret"]);
  // Something that isn't an opened manifest is not taken for one.
  for (const fake of [{}, null, second.sealed, { vaultId: "potomac", epoch: 1, serial: 2, versionOf: () => 1 }]) {
    await assert.rejects(open(vault, v1, { id: "secret", manifest: /** @type {any} */ (fake) }), refused("invalid-argument"));
  }
});

test("a version never goes back, and under one key it must go up", async () => {
  const first = await updateManifest(vault, null, { set: { a: 3, b: 1 } });
  for (const set of [{ a: 3 }, { a: 2 }, { a: 1 }]) await assert.rejects(updateManifest(vault, first.manifest, { set }), refused("invalid-argument"));
  for (const set of [{ a: 0 }, { a: -1 }, { a: 1.5 }, { a: "4" }, { a: null }, { "bad id!": 1 }, { "": 1 }]) {
    await assert.rejects(updateManifest(vault, first.manifest, { set: /** @type {any} */ (set) }), refused("invalid-argument"), JSON.stringify(set));
  }
  await assert.rejects(updateManifest(vault, first.manifest, { remove: ["never-there"] }), refused("invalid-argument"));
  await assert.rejects(updateManifest(vault, first.manifest, { remove: /** @type {any} */ ("a") }), refused("invalid-argument"));
  await assert.rejects(updateManifest(vault, first.manifest, { set: /** @type {any} */ ([["a", 4]]) }), refused("invalid-argument"));
  // Removing and setting in one change starts the item over.
  const again = await updateManifest(vault, first.manifest, { remove: ["a"], set: { a: 1 } });
  assert.equal(again.manifest.versionOf("a"), 1);
  // A Map works as well as an object.
  const mapped = await updateManifest(vault, first.manifest, { set: new Map([["a", 4], ["c", 1]]) });
  assert.deepEqual(mapped.manifest.ids(), ["a", "b", "c"]);
  // The manifest in hand is not changed by any of this.
  assert.equal(first.manifest.versionOf("a"), 3);
  assert.equal(first.manifest.size, 2);
});

test("ids that are also property names are just ids", async () => {
  const set = new Map([["__proto__", 2], ["constructor", 1], ["toString", 5], ["10", 1], ["9", 1]]);
  const { sealed, manifest } = await updateManifest(vault, null, { set });
  const opened = await openManifest(vault, sealed, { checkpoint: null });
  for (const one of [manifest, opened]) {
    assert.deepEqual(one.ids(), ["10", "9", "__proto__", "constructor", "toString"]);
    assert.equal(one.versionOf("__proto__"), 2);
    assert.equal(one.versionOf("hasOwnProperty"), undefined);
  }
  assert.equal(/** @type {any} */ ({}).polluted, undefined);
  const item = await seal(vault, { id: "__proto__", version: 2, value: "fine" });
  assert.equal(await open(vault, item, { id: "__proto__", manifest: opened }), "fine");
});

test("a changed, moved or foreign manifest is refused", async () => {
  const { sealed, manifest } = await updateManifest(vault, null, { set: { a: 1 } });
  const checkpoint = null;
  for (const field of /** @type {const} */ (["salt", "nonce", "ct"])) await assert.rejects(openManifest(vault, { ...sealed, [field]: flip(sealed[field]) }, { checkpoint }), refused("open-failed"), field);
  await assert.rejects(openManifest(vault, { ...sealed, serial: 2 }, { checkpoint }), refused("open-failed"));
  await assert.rejects(openManifest(vault, { ...sealed, vaultId: "other" }, { checkpoint }), refused("wrong-vault"));
  await assert.rejects(openManifest(vault, { ...sealed, epoch: 2 }, { checkpoint }), refused("wrong-epoch"));
  await assert.rejects(openManifest(vault, /** @type {any} */ ({ ...sealed, type: "item" }), { checkpoint }), refused("malformed"));
  await assert.rejects(openManifest(vault, /** @type {any} */ ({ ...sealed, v: 2 }), { checkpoint }), refused("unsupported"));
  for (const serial of [0, -1, 1.5, "1", 2 ** 31]) await assert.rejects(openManifest(vault, /** @type {any} */ ({ ...sealed, serial }), { checkpoint }), refused("malformed"), String(serial));
  await assert.rejects(openManifest(vault, /** @type {any} */ (null), { checkpoint }), refused("malformed"));

  // An item is not a manifest, and a manifest is not an item, though one key seals both.
  const item = await seal(vault, { id: "a", version: 1, value: { items: { a: 9 } } });
  await assert.rejects(openManifest(vault, /** @type {any} */ ({ ...item, type: "manifest", serial: 1 }), { checkpoint }), refused("open-failed"));
  await assert.rejects(open(vault, /** @type {any} */ ({ ...sealed, type: "item", id: "a", version: 1 }), { id: "a" }), refused("open-failed"));

  // Another vault's key doesn't open it, and another vault's manifest doesn't vouch for this vault's items.
  const other = (await createVault({ vaultId: "other", identity: mikey })).vault;
  const samename = (await createVault({ vaultId: "potomac", identity: jayanti })).vault;
  await assert.rejects(openManifest(other, sealed, { checkpoint }), refused("wrong-vault"));
  await assert.rejects(openManifest(samename, sealed, { checkpoint }), refused("open-failed"));
  const theirs = await updateManifest(other, null, { set: { a: 1 } });
  await assert.rejects(open(vault, item, { id: "a", manifest: theirs.manifest }), refused("wrong-vault"));
  await assert.rejects(updateManifest(other, manifest, { set: { a: 2 } }), refused("wrong-vault"));

  // A checkpoint for another vault, or a broken one, is refused, not ignored.
  await assert.rejects(openManifest(vault, sealed, { checkpoint: theirs.manifest.checkpoint }), refused("wrong-vault"));
  const { digest: _digest, ...noDigest } = manifest.checkpoint;
  for (const broken of [{}, { ...manifest.checkpoint, serial: 0 }, { ...manifest.checkpoint, epoch: "1" }, { ...manifest.checkpoint, type: "manifest" }, "checkpoint", 1, noDigest, { ...manifest.checkpoint, digest: "short" }, { ...manifest.checkpoint, digest: `${manifest.digest}A` }, { ...manifest.checkpoint, digest: 7 }]) {
    await assert.rejects(openManifest(vault, sealed, { checkpoint: /** @type {any} */ (broken) }), refused("malformed"), JSON.stringify(broken));
  }
  await assert.rejects(openManifest(vault, sealed, { checkpoint: /** @type {any} */ ({ ...manifest.checkpoint, v: 2 }) }), refused("unsupported"));
});

test("a locked vault neither opens nor updates a manifest", async () => {
  const { vault: mine, grant } = await createVault({ vaultId: "locking", identity: mikey });
  const { sealed, manifest } = await updateManifest(mine, null, { set: { a: 1 } });
  mine.lock();
  await assert.rejects(openManifest(mine, sealed, { checkpoint: null }), refused("locked"));
  await assert.rejects(updateManifest(mine, manifest, { set: { a: 2 } }), refused("locked"));
  const reopened = await openVault({ grant, identity: mikey, checkpoint: manifest.checkpoint });
  assert.equal((await openManifest(reopened, sealed, { checkpoint: manifest.checkpoint })).versionOf("a"), 1);
});

test("after the key is replaced: the old grant, the old manifest and the old items are all refused", async () => {
  const made = await createVault({ vaultId: "rotating", identity: mikey });
  const old = made.vault;
  const herGrant = await grantAccess({ vault: old, to: jayanti.member });
  const oldItem = await seal(old, { id: "secret", version: 1, value: "before" });
  const before = await updateManifest(old, null, { set: { secret: 1, unmoved: 1 } });

  // Jayanti is removed. Mikey rotates, seals the item again and updates the manifest.
  const { vault: next, grants } = await rotateVault({ vault: old, members: [] });
  const moved = await seal(next, { id: "secret", version: 1, value: "before" });
  const after = await updateManifest(next, before.manifest, { set: { secret: 1 } });
  assert.equal(after.sealed.epoch, 2);
  assert.equal(after.sealed.serial, 2);
  assert.equal(await open(next, moved, { id: "secret", manifest: after.manifest }), "before");
  // The item not yet sealed again is still listed, and says so when opened.
  const unmoved = await seal(old, { id: "unmoved", version: 1, value: "still old" });
  await assert.rejects(open(next, unmoved, { id: "unmoved", manifest: after.manifest }), refused("wrong-epoch"));
  // Under the new key a version still can't go back.
  await assert.rejects(updateManifest(next, after.manifest, { set: { secret: 1 } }), refused("invalid-argument"));

  // A device that saw the new state is offered the old one.
  const checkpoint = after.manifest.checkpoint;
  await assert.rejects(openVault({ grant: made.grant, identity: mikey, checkpoint }), refused("rolled-back"));
  await assert.rejects(openManifest(old, before.sealed, { checkpoint }), refused("rolled-back"));
  await assert.rejects(open(next, oldItem, { id: "secret", manifest: after.manifest }), refused("wrong-epoch"));
  await assert.rejects(open(old, oldItem, { id: "secret", manifest: after.manifest }), refused("wrong-epoch"));
  // The removed member, holding the old key, can't make a manifest the new vault accepts.
  const hers = await openVault({ grant: herGrant, identity: jayanti, trusted: [mikey.member] });
  const forged = await updateManifest(hers, before.manifest, { set: { secret: 9 } });
  await assert.rejects(openManifest(next, forged.sealed, { checkpoint }), refused("wrong-epoch"));
  await assert.rejects(openManifest(next, { ...forged.sealed, epoch: 2 }, { checkpoint }), refused("open-failed"));
  // The new grant opens with the checkpoint, and a newer serial under the old key is still older.
  const reopened = await openVault({ grant: /** @type {any} */ (grants[0]), identity: mikey, checkpoint });
  assert.equal(reopened.epoch, 2);
  assert.equal((await openManifest(reopened, after.sealed, { checkpoint })).serial, 2);
  await assert.rejects(openManifest(hers, forged.sealed, { checkpoint }), refused("rolled-back"));
  // A manifest from a newer key can't be followed by a vault holding the older key.
  await assert.rejects(updateManifest(old, after.manifest, { set: { secret: 2 } }), refused("wrong-epoch"));
});

test("openVault takes a checkpoint in place of a remembered epoch", async () => {
  const made = await createVault({ vaultId: "checked", identity: mikey });
  const { manifest } = await updateManifest(made.vault, null);
  assert.equal((await openVault({ grant: made.grant, identity: mikey, checkpoint: manifest.checkpoint })).epoch, 1);
  assert.equal((await openVault({ grant: made.grant, identity: mikey, checkpoint: null })).epoch, 1);
  const elsewhere = await updateManifest(vault, null);
  await assert.rejects(openVault({ grant: made.grant, identity: mikey, checkpoint: elsewhere.manifest.checkpoint }), refused("wrong-vault"));
  await assert.rejects(openVault({ grant: made.grant, identity: mikey, checkpoint: /** @type {any} */ ({ nonsense: true }) }), refused("malformed"));
});

test("a manifest too large to seal is refused", async () => {
  /** @type {Map<string, number>} */
  const set = new Map();
  for (let i = 0; i < 2200; i += 1) set.set(`${String(i).padStart(6, "0")}-${"x".repeat(121)}`, 1);
  await assert.rejects(updateManifest(vault, null, { set }), refused("too-large"));
  // Thousands of ordinary ids fit.
  const many = new Map(Array.from({ length: 5000 }, (_, i) => [`secret-${i}`, i + 1]));
  const { sealed } = await updateManifest(vault, null, { set: many });
  const opened = await openManifest(vault, sealed, { checkpoint: null });
  assert.equal(opened.size, 5000);
  assert.equal(opened.versionOf("secret-4999"), 5000);
});

test("two manifests with one serial: a device that saw one refuses the other", async () => {
  const base = await updateManifest(vault, null, { set: { shared: 1 } });
  // Mikey and Jayanti both change the vault from the same starting point.
  const mine = await updateManifest(vault, base.manifest, { set: { shared: 2 } });
  const hers = await updateManifest(vault, base.manifest, { set: { other: 1 } });
  assert.equal(mine.sealed.serial, 2);
  assert.equal(hers.sealed.serial, 2);
  assert.notEqual(mine.manifest.digest, hers.manifest.digest);
  // Same listing, sealed twice, is still two manifests.
  const twin = await updateManifest(vault, base.manifest, { set: { shared: 2 } });
  assert.notEqual(twin.manifest.digest, mine.manifest.digest);

  const checkpoint = mine.manifest.checkpoint;
  assert.equal((await openManifest(vault, mine.sealed, { checkpoint })).serial, 2);
  await assert.rejects(openManifest(vault, hers.sealed, { checkpoint }), refused("forked"));
  await assert.rejects(openManifest(vault, twin.sealed, { checkpoint }), refused("forked"));
  // The device that was still on the base takes whichever the server kept.
  assert.equal((await openManifest(vault, hers.sealed, { checkpoint: base.manifest.checkpoint })).versionOf("other"), 1);
  // A later manifest is fine whichever branch it follows: the serial moved on.
  const later = await updateManifest(vault, hers.manifest, { set: { other: 2 } });
  assert.equal((await openManifest(vault, later.sealed, { checkpoint })).serial, 3);
  // The fork check comes after the manifest is known to be genuine.
  await assert.rejects(openManifest(vault, { ...hers.sealed, ct: flip(hers.sealed.ct) }, { checkpoint }), refused("open-failed"));
});

test("checkpoint codes: the same for the same stored manifest, different for anything else", async () => {
  const first = await updateManifest(vault, null, { set: { a: 1 } });
  const opened = await openManifest(vault, copy(first.sealed), { checkpoint: null });
  const code = await checkpointCode(first.manifest.checkpoint);
  assert.match(code, /^([0-9A-HJKMNP-TV-Z]{5}-){3}[0-9A-HJKMNP-TV-Z]{5}$/);
  assert.equal(await checkpointCode(copy(opened.checkpoint)), code);
  const fork = await updateManifest(vault, null, { set: { a: 1 } });
  const next = await updateManifest(vault, first.manifest, { set: { a: 2 } });
  const codes = new Set([code]);
  for (const other of [fork.manifest.checkpoint, next.manifest.checkpoint, { ...first.manifest.checkpoint, serial: 2 }, { ...first.manifest.checkpoint, epoch: 2 }, { ...first.manifest.checkpoint, vaultId: "potomac2" }]) codes.add(await checkpointCode(other));
  assert.equal(codes.size, 6);
  for (const broken of [null, {}, "x", { ...first.manifest.checkpoint, digest: "nope" }]) await assert.rejects(checkpointCode(/** @type {any} */ (broken)), refused("malformed"));
});
