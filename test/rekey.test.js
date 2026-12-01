// Removing a member in one call: a new key, every item moved to it, the
// manifest carried over, and a list of what the old key could read.
import assert from "node:assert/strict";
import { before, test } from "node:test";
import { createIdentity, createVault, grantAccess, open, openManifest, openVault, rekeyVault, seal, updateManifest, VaultError } from "../src/index.js";
import * as reference from "./reference.js";

const PASSPHRASE = "harbor lantern quartz meadow";
/** @param {string} code */
const refused = (code) => (/** @type {unknown} */ error) => error instanceof VaultError && error.code === code;

/** @type {Awaited<ReturnType<typeof createIdentity>>[]} */
let people;

before(async () => {
  people = await Promise.all(["mikey", "jayanti", "contractor"].map((memberId) => createIdentity({ memberId, passphrase: PASSPHRASE })));
});

/** A vault with three members and three items, as the server would hold it. */
async function shared() {
  const [mikey, jayanti, contractor] = /** @type {[typeof people[0], typeof people[0], typeof people[0]]} */ (people);
  const made = await createVault({ vaultId: "team", identity: mikey.identity });
  const grants = { jayanti: await grantAccess({ vault: made.vault, to: jayanti.identity.member }), contractor: await grantAccess({ vault: made.vault, to: contractor.identity.member }) };
  const values = { "api-key": { name: "API_KEY", value: "k-123" }, "db-url": "postgres://example", note: ["é", 1, null] };
  const items = [await seal(made.vault, { id: "api-key", version: 3, value: values["api-key"] }), await seal(made.vault, { id: "db-url", version: 1, value: values["db-url"] }), await seal(made.vault, { id: "note", version: 2, value: values.note })];
  const { sealed, manifest } = await updateManifest(made.vault, null, { set: { "api-key": 3, "db-url": 1, note: 2 } });
  return { mikey, jayanti, contractor, vault: made.vault, ownGrant: made.grant, grants, values, items, sealed, manifest };
}

test("one call: new key, grants for who stays, every item moved, manifest carried, and what was exposed", async () => {
  const s = await shared();
  const done = await rekeyVault({ vault: s.vault, members: [s.jayanti.identity.member], manifest: s.manifest, items: s.items });

  assert.equal(done.vault.epoch, 2);
  assert.equal(done.vault.vaultId, "team");
  assert.deepEqual(done.grants.map((grant) => grant.to.memberId), ["mikey", "jayanti"]);
  assert.deepEqual(done.exposed, ["api-key", "db-url", "note"]);
  assert.deepEqual(done.items.map((item) => [item.id, item.version, item.epoch]).sort(), [["api-key", 3, 2], ["db-url", 1, 2], ["note", 2, 2]]);
  assert.equal(done.sealed.epoch, 2);
  assert.equal(done.sealed.serial, 2);
  assert.deepEqual(done.manifest.ids(), ["api-key", "db-url", "note"]);

  // Who stays opens the new vault with the new checkpoint and reads everything.
  const checkpoint = done.manifest.checkpoint;
  const hers = await openVault({ grant: /** @type {any} */ (done.grants[1]), identity: s.jayanti.identity, trusted: [s.mikey.identity.member], checkpoint: s.manifest.checkpoint });
  const manifest = await openManifest(hers, done.sealed, { checkpoint: s.manifest.checkpoint });
  for (const item of done.items) assert.deepEqual(await open(hers, item, { id: item.id, manifest }), s.values[/** @type {keyof typeof s.values} */ (item.id)]);

  // Who was removed still has the old key. It opens nothing new, and old state is refused by devices that moved on.
  const theirs = await openVault({ grant: s.grants.contractor, identity: s.contractor.identity, trusted: [s.mikey.identity.member] });
  for (const item of done.items) await assert.rejects(open(theirs, item, { id: item.id }), refused("wrong-epoch"));
  await assert.rejects(openManifest(theirs, done.sealed, { checkpoint: null }), refused("wrong-epoch"));
  await assert.rejects(openVault({ grant: s.ownGrant, identity: s.mikey.identity, checkpoint }), refused("rolled-back"));
  await assert.rejects(openManifest(s.vault, s.sealed, { checkpoint }), refused("rolled-back"));
  // Their old private key can't open the new grants either: by another implementation, with their raw key.
  const contractorKey = reference.privateKeyOf(s.contractor.record, { passphrase: PASSPHRASE });
  for (const grant of done.grants) assert.throws(() => reference.vaultKeyOf(grant, contractorKey));
  // And the new key really is a different key.
  const mikeyKey = reference.privateKeyOf(s.mikey.record, { passphrase: PASSPHRASE });
  assert.notDeepEqual(reference.vaultKeyOf(done.grants[0], mikeyKey), reference.vaultKeyOf(s.ownGrant, mikeyKey));
});

test("with an item missing, extra, doubled or wrong, nothing is done", async () => {
  const s = await shared();
  const [a, b, c] = /** @type {[typeof s.items[0], typeof s.items[0], typeof s.items[0]]} */ (s.items);
  const stray = await seal(s.vault, { id: "stray", version: 1, value: 1 });
  const stale = await seal(s.vault, { id: "api-key", version: 2, value: "older" });
  const base = { vault: s.vault, members: [], manifest: s.manifest };
  await assert.rejects(rekeyVault({ ...base, items: [a, b] }), refused("invalid-argument"));
  await assert.rejects(rekeyVault({ ...base, items: [] }), refused("invalid-argument"));
  await assert.rejects(rekeyVault({ ...base, items: [a, b, c, stray] }), refused("invalid-argument"));
  await assert.rejects(rekeyVault({ ...base, items: [a, b, stray] }), refused("invalid-argument"));
  await assert.rejects(rekeyVault({ ...base, items: [a, a, b] }), refused("invalid-argument"));
  await assert.rejects(rekeyVault({ ...base, items: [stale, b, c] }), refused("rolled-back"));
  await assert.rejects(rekeyVault({ ...base, items: [{ ...a, ct: b.ct }, b, c] }), refused("open-failed"));
  await assert.rejects(rekeyVault({ ...base, items: /** @type {any} */ ([a, b, null]) }), refused("malformed"));
  await assert.rejects(rekeyVault({ ...base, items: /** @type {any} */ ("abc") }), refused("invalid-argument"));
  await assert.rejects(rekeyVault(/** @type {any} */ ({ vault: s.vault, members: [], items: s.items })), refused("invalid-argument"));
  await assert.rejects(rekeyVault({ ...base, items: s.items, members: /** @type {any} */ ([{ memberId: "x" }]) }), refused("invalid-argument"));
  // Another vault's manifest doesn't stand in for this one's.
  const other = await createVault({ vaultId: "other", identity: s.mikey.identity });
  const theirs = await updateManifest(other.vault, null);
  await assert.rejects(rekeyVault({ vault: s.vault, members: [], manifest: theirs.manifest, items: [] }), refused("wrong-vault"));
  // After all those refusals the old vault is untouched and still works.
  assert.equal(s.vault.epoch, 1);
  assert.deepEqual(await open(s.vault, a, { id: "api-key", manifest: s.manifest }), s.values["api-key"]);
});

test("a vault with no manifest yet, or a locked one", async () => {
  const [mikey] = /** @type {[typeof people[0]]} */ (people);
  const made = await createVault({ vaultId: "empty", identity: mikey.identity });
  const done = await rekeyVault({ vault: made.vault, members: [], manifest: null, items: [] });
  assert.equal(done.vault.epoch, 2);
  assert.equal(done.sealed.serial, 1);
  assert.deepEqual(done.exposed, []);
  assert.deepEqual(done.items, []);
  // Items but no manifest to check them against: not this function's job.
  const item = await seal(made.vault, { id: "x", version: 1, value: 1 });
  await assert.rejects(rekeyVault({ vault: made.vault, members: [], manifest: null, items: [item] }), refused("invalid-argument"));
  made.vault.lock();
  await assert.rejects(rekeyVault({ vault: made.vault, members: [], manifest: null, items: [] }), refused("locked"));
});
