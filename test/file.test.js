// Files: bytes too big to be an item, sealed under the vault key with an
// envelope to store as JSON and a body to store as bytes.
import assert from "node:assert/strict";
import { before, test } from "node:test";
import { createIdentity, createVault, grantAccess, MAX_FILE_BYTES, open, openFile, openManifest, openVault, rekeyVault, seal, sealFile, updateManifest, VaultError } from "../src/index.js";

const PASSPHRASE = "harbor lantern quartz meadow";
/** @param {string} code */
const refused = (code) => (/** @type {unknown} */ error) => error instanceof VaultError && error.code === code;
/** @template T @param {T} value @returns {T} */
const copy = (value) => JSON.parse(JSON.stringify(value));
const text = (/** @type {string} */ value) => new TextEncoder().encode(value);
const PDF = text("%PDF-1.7\nPotomac Solutions LLC, EIN letter\n%%EOF\n");

/** @type {Awaited<ReturnType<typeof createIdentity>>[]} */
let people;
/** @type {Awaited<ReturnType<typeof createVault>>} */
let made;

before(async () => {
  people = await Promise.all(["mikey", "jayanti", "contractor"].map((memberId) => createIdentity({ memberId, passphrase: PASSPHRASE })));
  made = await createVault({ vaultId: "potomac", identity: /** @type {typeof people[0]} */ (people[0]).identity });
});

test("a sealed file opens again, and nothing readable is in what's stored", async () => {
  const { vault } = made;
  const { sealed, body } = await sealFile(vault, { id: "f1", version: 1, bytes: PDF });
  assert.deepEqual(Object.keys(sealed).sort(), ["epoch", "id", "nonce", "salt", "size", "type", "v", "vaultId", "version"]);
  assert.equal(sealed.type, "file");
  assert.equal(sealed.size, body.length);
  assert.ok(body instanceof Uint8Array);
  const stored = JSON.stringify(sealed) + new TextDecoder().decode(body);
  for (const word of ["PDF", "Potomac", "EIN"]) assert.ok(!stored.includes(word));
  assert.deepEqual(await openFile(vault, copy(sealed), body, { id: "f1" }), PDF);
  assert.deepEqual(await openFile(vault, sealed, body, { id: "f1", version: 1 }), PDF);
  // Sealing the same bytes twice never gives the same body.
  const again = await sealFile(vault, { id: "f1", version: 1, bytes: PDF });
  assert.notDeepEqual(again.body, body);
  assert.notEqual(again.sealed.salt, sealed.salt);
});

test("any bytes round-trip, empty and binary included, and sizes are rounded to 64", async () => {
  const { vault } = made;
  const all = new Uint8Array(256).map((_, i) => i);
  for (const bytes of [new Uint8Array(0), new Uint8Array([0]), all, new Uint8Array(100_000).fill(7)]) {
    const { sealed, body } = await sealFile(vault, { id: "b", version: 1, bytes });
    assert.equal((body.length - 16) % 64, 0);
    assert.equal(body.length, Math.ceil((4 + bytes.length) / 64) * 64 + 16);
    assert.deepEqual(await openFile(vault, sealed, body, { id: "b" }), bytes);
  }
  const sizes = new Set();
  for (let length = 0; length <= 50; length += 5) sizes.add((await sealFile(vault, { id: "p", version: 1, bytes: new Uint8Array(length) })).body.length);
  assert.equal(sizes.size, 1);
});

test("sealing leaves the caller's bytes alone, and opening answers a copy", async () => {
  const { vault } = made;
  const bytes = text("keep me");
  const { sealed, body } = await sealFile(vault, { id: "k", version: 1, bytes });
  assert.deepEqual(bytes, text("keep me"));
  const opened = await openFile(vault, sealed, body, { id: "k" });
  opened.fill(0);
  assert.deepEqual(await openFile(vault, sealed, body, { id: "k" }), text("keep me"));
});

test("a file moved, relabelled, changed or given another body is refused", async () => {
  const { vault } = made;
  const one = await sealFile(vault, { id: "one", version: 1, bytes: text("first") });
  const two = await sealFile(vault, { id: "two", version: 1, bytes: text("second") });
  await assert.rejects(openFile(vault, one.sealed, one.body, { id: "two" }), refused("wrong-record"));
  await assert.rejects(openFile(vault, one.sealed, one.body, { id: "one", version: 2 }), refused("wrong-record"));
  // The envelope relabelled: the id, version or epoch it binds no longer match.
  await assert.rejects(openFile(vault, { ...one.sealed, id: "two" }, one.body, { id: "two" }), refused("open-failed"));
  await assert.rejects(openFile(vault, { ...one.sealed, version: 2 }, one.body, { id: "one" }), refused("open-failed"));
  await assert.rejects(openFile(vault, { ...one.sealed, epoch: 2 }, one.body, { id: "one" }), refused("wrong-epoch"));
  await assert.rejects(openFile(vault, { ...one.sealed, vaultId: "other" }, one.body, { id: "one" }), refused("wrong-vault"));
  // One file's body under another's envelope.
  await assert.rejects(openFile(vault, one.sealed, two.body, { id: "one" }), refused("open-failed"));
  // A changed byte anywhere in the body.
  for (const at of [0, 10, one.body.length - 1]) {
    const changed = one.body.slice();
    changed[at] = /** @type {number} */ (changed[at]) ^ 1;
    await assert.rejects(openFile(vault, one.sealed, changed, { id: "one" }), refused("open-failed"));
  }
  // A cut or lengthened body.
  await assert.rejects(openFile(vault, one.sealed, one.body.subarray(0, one.body.length - 64), { id: "one" }), refused("malformed"));
  await assert.rejects(openFile(vault, one.sealed, new Uint8Array([...one.body, 0]), { id: "one" }), refused("malformed"));
});

test("a file and an item can't stand in for each other", async () => {
  const { vault } = made;
  const file = await sealFile(vault, { id: "x", version: 1, bytes: text('"a value"') });
  const item = await seal(vault, { id: "x", version: 1, value: "a value" });
  await assert.rejects(open(vault, /** @type {any} */ ({ ...file.sealed, type: "item", ct: "" })), refused("invalid-argument"));
  await assert.rejects(open(vault, /** @type {any} */ (file.sealed), { id: "x" }), refused("malformed"));
  await assert.rejects(openFile(vault, /** @type {any} */ (item), new Uint8Array(80), { id: "x" }), refused("malformed"));
  // The same box bytes under the other kind's purpose don't open.
  const ct = Buffer.from(file.body).toString("base64url");
  await assert.rejects(open(vault, { ...item, salt: file.sealed.salt, nonce: file.sealed.nonce, ct }, { id: "x" }), refused("open-failed"));
});

test("bad input is refused before anything is sealed", async () => {
  const { vault } = made;
  await assert.rejects(sealFile(vault, /** @type {any} */ ({ id: "a", version: 1, bytes: "text" })), refused("invalid-argument"));
  await assert.rejects(sealFile(vault, /** @type {any} */ ({ id: "a b", version: 1, bytes: PDF })), refused("invalid-argument"));
  await assert.rejects(sealFile(vault, /** @type {any} */ ({ id: "a", version: 0, bytes: PDF })), refused("invalid-argument"));
  await assert.rejects(sealFile(vault, { id: "a", version: 1, bytes: new Uint8Array(MAX_FILE_BYTES + 1) }), refused("too-large"));
  const { sealed, body } = await sealFile(vault, { id: "a", version: 1, bytes: PDF });
  await assert.rejects(openFile(vault, sealed, /** @type {any} */ (Array.from(body)), { id: "a" }), refused("invalid-argument"));
  await assert.rejects(openFile(vault, { ...sealed, size: 17 }, body, { id: "a" }), refused("malformed"));
  await assert.rejects(openFile(vault, { ...sealed, salt: "short" }, body, { id: "a" }), refused("malformed"));
  await assert.rejects(openFile(vault, /** @type {any} */ ({ ...sealed, v: 2 }), body, { id: "a" }), refused("unsupported"));
  const locked = (await createVault({ vaultId: "locked", identity: /** @type {typeof people[0]} */ (people[0]).identity })).vault;
  locked.lock();
  await assert.rejects(sealFile(locked, { id: "a", version: 1, bytes: PDF }), refused("locked"));
  await assert.rejects(openFile(locked, sealed, body, { id: "a" }), refused("locked"));
});

test("a member given access opens files; the manifest refuses an old or removed copy", async () => {
  const [mikey, jayanti] = /** @type {[typeof people[0], typeof people[0]]} */ (people);
  const own = await createVault({ vaultId: "shared", identity: mikey.identity });
  const v1 = await sealFile(own.vault, { id: "letter", version: 1, bytes: text("first draft") });
  const v2 = await sealFile(own.vault, { id: "letter", version: 2, bytes: text("signed copy") });
  const first = await updateManifest(own.vault, null, { set: { letter: 2 } });
  const grant = await grantAccess({ vault: own.vault, to: jayanti.identity.member });
  const hers = await openVault({ grant, identity: jayanti.identity, trusted: [mikey.identity.member] });
  const manifest = await openManifest(hers, first.sealed, { checkpoint: null });
  assert.deepEqual(await openFile(hers, v2.sealed, v2.body, { id: "letter", manifest }), text("signed copy"));
  await assert.rejects(openFile(hers, v1.sealed, v1.body, { id: "letter", manifest }), refused("rolled-back"));
  const removed = await updateManifest(own.vault, first.manifest, { remove: ["letter"] });
  await assert.rejects(openFile(own.vault, v2.sealed, v2.body, { id: "letter", manifest: removed.manifest }), refused("wrong-record"));
});

test("rekeying carries files over, and refuses to leave one behind", async () => {
  const [mikey, jayanti, contractor] = /** @type {[typeof people[0], typeof people[0], typeof people[0]]} */ (people);
  const own = await createVault({ vaultId: "team", identity: mikey.identity });
  const theirGrant = await grantAccess({ vault: own.vault, to: contractor.identity.member });
  const item = await seal(own.vault, { id: "api-key", version: 1, value: "k-123" });
  const file = await sealFile(own.vault, { id: "ein-letter", version: 3, bytes: PDF });
  const { manifest } = await updateManifest(own.vault, null, { set: { "api-key": 1, "ein-letter": 3 } });

  await assert.rejects(rekeyVault({ vault: own.vault, members: [jayanti.identity.member], manifest, items: [item] }), refused("invalid-argument"));
  await assert.rejects(rekeyVault({ vault: own.vault, members: [jayanti.identity.member], manifest, items: [item], files: [file, file] }), refused("invalid-argument"));

  const done = await rekeyVault({ vault: own.vault, members: [jayanti.identity.member], manifest, items: [item], files: [file] });
  assert.deepEqual(done.exposed, ["api-key", "ein-letter"]);
  assert.equal(done.files.length, 1);
  const moved = /** @type {typeof done.files[0]} */ (done.files[0]);
  assert.deepEqual([moved.sealed.id, moved.sealed.version, moved.sealed.epoch], ["ein-letter", 3, 2]);
  assert.deepEqual(await openFile(done.vault, moved.sealed, moved.body, { id: "ein-letter", manifest: done.manifest }), PDF);
  // The old key opens nothing that was moved.
  const theirs = await openVault({ grant: theirGrant, identity: contractor.identity, trusted: [mikey.identity.member] });
  await assert.rejects(openFile(theirs, moved.sealed, moved.body, { id: "ein-letter" }), refused("wrong-epoch"));
  // Without files, rekeying answers an empty list.
  const plain = await createVault({ vaultId: "plain", identity: mikey.identity });
  const plainItem = await seal(plain.vault, { id: "a", version: 1, value: 1 });
  const plainManifest = (await updateManifest(plain.vault, null, { set: { a: 1 } })).manifest;
  assert.deepEqual((await rekeyVault({ vault: plain.vault, members: [], manifest: plainManifest, items: [plainItem] })).files, []);
});
