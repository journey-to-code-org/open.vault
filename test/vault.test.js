import assert from "node:assert/strict";
import { before, test } from "node:test";
import { createIdentity, createVault, grantAccess, MAX_ITEM_BYTES, open, openVault, rotateVault, seal, VaultError } from "../src/index.js";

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
/** @type {import("../src/index.js").Identity} */
let mallory;
/** @type {Awaited<ReturnType<typeof createVault>>} */
let made;

before(async () => {
  [mikey, jayanti, mallory] = (await Promise.all(["mikey", "jayanti", "mallory"].map((memberId) => createIdentity({ memberId, passphrase: PASSPHRASE })))).map((one) => one.identity);
  made = await createVault({ vaultId: "potomac", identity: mikey });
});

test("a new vault: sealed items open again, and nothing readable is in what's stored", async () => {
  const { vault, grant } = made;
  assert.equal(vault.vaultId, "potomac");
  assert.equal(vault.epoch, 1);
  assert.deepEqual(Object.keys(vault).sort(), ["epoch", "vaultId"]);
  const secret = { name: "BREVO_API_KEY", value: "xkeysib-0123456789abcdef", note: "production" };
  const sealed = await seal(vault, { id: "s1", version: 1, value: secret });
  assert.deepEqual(Object.keys(sealed).sort(), ["ct", "epoch", "id", "nonce", "salt", "type", "v", "vaultId", "version"]);
  const stored = JSON.stringify([sealed, grant]);
  for (const word of ["BREVO", "xkeysib", "production"]) assert.ok(!stored.includes(word));
  assert.deepEqual(await open(vault, copy(sealed), { id: "s1" }), secret);
  assert.deepEqual(await open(vault, sealed, { id: "s1", version: 1 }), secret);
  // Sealing the same thing twice never gives the same bytes.
  const again = await seal(vault, { id: "s1", version: 1, value: secret });
  assert.notEqual(again.ct, sealed.ct);
  assert.notEqual(again.salt, sealed.salt);
  // Any JSON value round-trips.
  for (const value of ["", "text", 0, null, [], [1, "two", { three: 3 }], { nested: { deep: ["é", "🔑"] } }]) {
    assert.deepEqual(await open(vault, await seal(vault, { id: "j", version: 1, value }), { id: "j" }), value);
  }
});

test("values of nearby lengths seal to the same size", async () => {
  const { vault } = made;
  const sizes = new Set();
  for (let length = 0; length <= 50; length += 5) sizes.add((await seal(vault, { id: "p", version: 1, value: "x".repeat(length) })).ct.length);
  assert.equal(sizes.size, 1);
});

test("an item moved, relabelled or changed is refused", async () => {
  const { vault } = made;
  const one = await seal(vault, { id: "one", version: 1, value: "first" });
  const two = await seal(vault, { id: "two", version: 1, value: "second" });
  // Asking for one record and being handed another.
  await assert.rejects(open(vault, two, { id: "one" }), refused("wrong-record"));
  // The server relabelling a row as another record, version, epoch or vault: the label is bound in.
  await assert.rejects(open(vault, { ...two, id: "one" }, { id: "one" }), refused("open-failed"));
  await assert.rejects(open(vault, { ...one, version: 2 }, { id: "one" }), refused("open-failed"));
  await assert.rejects(open(vault, { ...one, version: 2 }, { id: "one", version: 1 }), refused("wrong-record"));
  await assert.rejects(open(vault, { ...one, epoch: 2 }, { id: "one" }), refused("wrong-epoch"));
  await assert.rejects(open(vault, { ...one, vaultId: "other" }, { id: "one" }), refused("wrong-vault"));
  // One record's ciphertext under another's label.
  await assert.rejects(open(vault, { ...one, salt: two.salt, nonce: two.nonce, ct: two.ct }, { id: "one" }), refused("open-failed"));
  // An older genuine version is caught when the caller says which version it last saw.
  const newer = await seal(vault, { id: "one", version: 2, value: "changed" });
  await assert.rejects(open(vault, one, { id: "one", version: 2 }), refused("wrong-record"));
  assert.equal(await open(vault, newer, { id: "one", version: 2 }), "changed");
  // Any changed byte.
  for (const field of /** @type {const} */ (["salt", "nonce", "ct"])) {
    await assert.rejects(open(vault, { ...one, [field]: flip(one[field]) }, { id: "one" }), refused("open-failed"), field);
  }
});

test("malformed and oversized items are refused", async () => {
  const { vault } = made;
  const item = await seal(vault, { id: "m", version: 1, value: "x" });
  const cases = [
    [null, "malformed"],
    [{ ...item, type: "grant" }, "malformed"],
    [{ ...item, v: 2 }, "unsupported"],
    [{ ...item, version: 0 }, "malformed"],
    [{ ...item, version: 1.5 }, "malformed"],
    [{ ...item, epoch: "1" }, "malformed"],
    [{ ...item, id: "has space" }, "malformed"],
    [{ ...item, nonce: "AAAA" }, "malformed"],
    [{ ...item, ct: "AAAA" }, "malformed"],
    [{ ...item, ct: "A".repeat(2 * MAX_ITEM_BYTES) }, "too-large"],
  ];
  for (const [value, code] of cases) {
    await assert.rejects(open(vault, value, { id: "m" }), refused(/** @type {string} */ (code)), JSON.stringify(value)?.slice(0, 80));
  }
  await assert.rejects(seal(vault, { id: "big", version: 1, value: "x".repeat(MAX_ITEM_BYTES) }), refused("too-large"));
  await assert.rejects(seal(vault, { id: "fn", version: 1, value: undefined }), refused("invalid-argument"));
  await assert.rejects(seal(vault, { id: "big", version: 1, value: 10n }), refused("invalid-argument"));
  const loop = /** @type {Record<string, unknown>} */ ({});
  loop["self"] = loop;
  await assert.rejects(seal(vault, { id: "loop", version: 1, value: loop }), refused("invalid-argument"));
  await assert.rejects(seal(vault, { id: "", version: 1, value: 1 }), refused("invalid-argument"));
  await assert.rejects(seal({ vaultId: "potomac", epoch: 1 }, { id: "a", version: 1, value: 1 }), refused("invalid-argument"));
});

test("sharing: a grant lets the second member in, once she trusts the sender's key", async () => {
  const { vault } = made;
  const sealed = await seal(vault, { id: "shared", version: 1, value: "for both of us" });
  const grant = await grantAccess({ vault, to: jayanti.member });
  assert.deepEqual(grant.from, mikey.member);
  assert.deepEqual(grant.to, jayanti.member);

  // Before she has checked Mikey's fingerprint, the grant is refused.
  await assert.rejects(openVault({ grant, identity: jayanti }), refused("untrusted-sender"));
  await assert.rejects(openVault({ grant, identity: jayanti, trusted: [mallory.member] }), refused("untrusted-sender"));

  const hers = await openVault({ grant: copy(grant), identity: jayanti, trusted: [mikey.member], vaultId: "potomac", atLeastEpoch: 1 });
  assert.equal(hers.epoch, 1);
  assert.equal(await open(hers, sealed, { id: "shared" }), "for both of us");
  // What she seals, he opens.
  assert.equal(await open(vault, await seal(hers, { id: "reply", version: 1, value: "got it" }), { id: "reply" }), "got it");
  // She can let someone else in too, from her own grant.
  const onward = await grantAccess({ vault: hers, to: mallory.member });
  assert.deepEqual(onward.from, jayanti.member);
  assert.equal((await openVault({ grant: onward, identity: mallory, trusted: [jayanti.member] })).vaultId, "potomac");

  // The creator's own grant reopens the vault with nobody else trusted.
  const reopened = await openVault({ grant: made.grant, identity: mikey });
  assert.equal(await open(reopened, sealed, { id: "shared" }), "for both of us");
});

test("a grant is only for the member it names", async () => {
  const { vault } = made;
  const grant = await grantAccess({ vault, to: jayanti.member });
  await assert.rejects(openVault({ grant, identity: mallory, trusted: [mikey.member] }), refused("not-for-you"));
  // Readdressed by the server: the recipient is bound in.
  await assert.rejects(openVault({ grant: { ...grant, to: mallory.member }, identity: mallory, trusted: [mikey.member] }), refused("open-failed"));
  // Relabelled as another vault or epoch.
  await assert.rejects(openVault({ grant: { ...grant, vaultId: "other" }, identity: jayanti, trusted: [mikey.member] }), refused("open-failed"));
  await assert.rejects(openVault({ grant: { ...grant, epoch: 2 }, identity: jayanti, trusted: [mikey.member] }), refused("open-failed"));
  await assert.rejects(openVault({ grant, identity: jayanti, trusted: [mikey.member], vaultId: "other" }), refused("wrong-vault"));
  for (const field of /** @type {const} */ (["salt", "nonce", "ct"])) {
    await assert.rejects(openVault({ grant: { ...grant, [field]: flip(grant[field]) }, identity: jayanti, trusted: [mikey.member] }), refused("open-failed"), field);
  }
});

test("a server can't plant its own vault key on a member", async () => {
  // Anyone can seal something to a public key. Mallory (or the server)
  // makes her own vault and a real grant of it to Jayanti.
  const planted = await createVault({ vaultId: "potomac", identity: mallory });
  const fromMallory = await grantAccess({ vault: planted.vault, to: jayanti.member });
  // Honest about its sender: refused, since Jayanti never checked Mallory's key.
  await assert.rejects(openVault({ grant: fromMallory, identity: jayanti, trusted: [mikey.member] }), refused("untrusted-sender"));
  // Claiming to be from Mikey: it passes the trust list, but only Mikey's key could have sealed it.
  await assert.rejects(openVault({ grant: { ...fromMallory, from: mikey.member }, identity: jayanti, trusted: [mikey.member] }), refused("open-failed"));
  // Mikey's member id with Mallory's key: not the member Jayanti trusts.
  await assert.rejects(openVault({ grant: { ...fromMallory, from: { memberId: "mikey", publicKey: mallory.publicKey } }, identity: jayanti, trusted: [mikey.member] }), refused("untrusted-sender"));
  // A real grant from Mikey with its one-time key swapped.
  const real = await grantAccess({ vault: made.vault, to: jayanti.member });
  await assert.rejects(openVault({ grant: { ...real, ephemeralKey: fromMallory.ephemeralKey }, identity: jayanti, trusted: [mikey.member] }), refused("open-failed"));
  // And an item sealed under a planted key doesn't open in the real vault.
  const fake = await seal(planted.vault, { id: "s1", version: 1, value: "fake" });
  await assert.rejects(open(made.vault, fake, { id: "s1" }), refused("open-failed"));
});

test("malformed grants are refused", async () => {
  const grant = await grantAccess({ vault: made.vault, to: jayanti.member });
  const cases = [
    [null, "malformed"],
    [{ ...grant, type: "item" }, "malformed"],
    [{ ...grant, v: 0 }, "unsupported"],
    [{ ...grant, epoch: 0 }, "malformed"],
    [{ ...grant, from: null }, "malformed"],
    [{ ...grant, to: { memberId: "jayanti" } }, "malformed"],
    [{ ...grant, ephemeralKey: "AAAA" }, "malformed"],
    [{ ...grant, ct: "A".repeat(500) }, "too-large"],
    // 65 bytes that are not a point on the curve.
    [{ ...grant, ephemeralKey: Buffer.concat([Buffer.from([4]), Buffer.alloc(64, 1)]).toString("base64url") }, "malformed"],
  ];
  for (const [value, code] of cases) {
    await assert.rejects(openVault({ grant: value, identity: jayanti, trusted: [mikey.member] }), refused(/** @type {string} */ (code)), JSON.stringify(value)?.slice(0, 80));
  }
  await assert.rejects(grantAccess({ vault: made.vault, to: { memberId: "x", publicKey: "nope" } }), refused("invalid-argument"));
});

test("removing a member: a new key at the next epoch, which the removed member never gets", async () => {
  const start = await createVault({ vaultId: "team", identity: mikey });
  const old = await seal(start.vault, { id: "s", version: 1, value: "before" });
  const jGrant = await grantAccess({ vault: start.vault, to: jayanti.member });
  const mGrant = await grantAccess({ vault: start.vault, to: mallory.member });
  const malloryOld = await openVault({ grant: mGrant, identity: mallory, trusted: [mikey.member] });

  // Mallory is removed: only Jayanti stays (listing the caller too is harmless).
  const { vault: next, grants } = await rotateVault({ vault: start.vault, members: [jayanti.member, mikey.member] });
  assert.equal(next.epoch, 2);
  assert.deepEqual(grants.map((one) => one.to.memberId), ["mikey", "jayanti"]);
  assert.ok(grants.every((one) => one.epoch === 2 && one.from.memberId === "mikey"));

  // Items are opened with the old vault and sealed again with the new one.
  const moved = await seal(next, { id: "s", version: 2, value: await open(start.vault, old, { id: "s" }) });
  const hers = await openVault({ grant: /** @type {any} */ (grants[1]), identity: jayanti, trusted: [mikey.member], atLeastEpoch: 2 });
  assert.equal(await open(hers, moved, { id: "s" }), "before");

  // The removed member's key opens nothing sealed after.
  await assert.rejects(open(malloryOld, moved, { id: "s" }), refused("wrong-epoch"));
  await assert.rejects(open(malloryOld, { ...moved, epoch: 1 }, { id: "s" }), refused("open-failed"));
  // Old items don't open under the new key either: nothing mixes epochs.
  await assert.rejects(open(next, old, { id: "s" }), refused("wrong-epoch"));
  // A server handing Jayanti her old grant back is caught once her device remembers epoch 2.
  await assert.rejects(openVault({ grant: jGrant, identity: jayanti, trusted: [mikey.member], atLeastEpoch: 2 }), refused("wrong-epoch"));
  // Mallory can't mint herself a grant for the new epoch from the old key.
  const forged = await grantAccess({ vault: malloryOld, to: mallory.member });
  assert.equal(forged.epoch, 1);
  await assert.rejects(openVault({ grant: { ...forged, epoch: 2 }, identity: mallory }), refused("open-failed"));

  await assert.rejects(rotateVault({ vault: next, members: [jayanti.member, jayanti.member] }), refused("invalid-argument"));
  await assert.rejects(rotateVault({ vault: next }), refused("invalid-argument"));
});

test("locking drops the keys", async () => {
  const me = (await createIdentity({ memberId: "temp", passphrase: PASSPHRASE })).identity;
  const { vault, grant } = await createVault({ vaultId: "v", identity: me });
  const sealed = await seal(vault, { id: "a", version: 1, value: 1 });
  const second = await openVault({ grant, identity: me });

  vault.lock();
  assert.equal(vault.locked, true);
  await assert.rejects(seal(vault, { id: "a", version: 2, value: 2 }), refused("locked"));
  await assert.rejects(open(vault, sealed, { id: "a" }), refused("locked"));
  await assert.rejects(grantAccess({ vault, to: jayanti.member }), refused("locked"));
  assert.equal(await open(second, sealed, { id: "a" }), 1, "another open copy is its own");

  // A locked identity opens no vault and grants nothing, though an already-open vault still reads.
  me.lock();
  assert.equal(me.locked, true);
  await assert.rejects(openVault({ grant, identity: me }), refused("locked"));
  await assert.rejects(createVault({ vaultId: "w", identity: me }), refused("locked"));
  await assert.rejects(grantAccess({ vault: second, to: jayanti.member }), refused("locked"));
  await assert.rejects(rotateVault({ vault: second, members: [] }), refused("locked"));
  assert.equal(await open(second, sealed, { id: "a" }), 1);
});
