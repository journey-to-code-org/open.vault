// Two checks that the format is what docs/DESIGN.md says, not only
// something the library agrees with itself about:
//   1. The library opens fixed vectors made by a separate implementation.
//   2. That implementation opens what the library seals.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { createIdentity, createVault, fingerprint, FORMAT_VERSION, grantAccess, open, openVault, seal, unlockIdentity } from "../src/index.js";
import * as reference from "./reference.js";

const vectors = JSON.parse(readFileSync(new URL("./vectors.json", import.meta.url), "utf8"));

test("the library opens the fixed vectors", async () => {
  assert.equal(vectors.format, FORMAT_VERSION);
  const [mikey, jayanti] = vectors.members;
  for (const one of vectors.members) {
    assert.equal(await fingerprint(one.record), one.fingerprint);
    assert.equal((await unlockIdentity(one.record, { recoveryCode: one.recoveryCode })).publicKey, one.record.publicKey);
  }
  const me = await unlockIdentity(mikey.record, { passphrase: mikey.passphrase });
  const her = await unlockIdentity(jayanti.record, { passphrase: jayanti.passphrase });
  const mine = await openVault({ grant: vectors.grants.mikeyToMikey, identity: me, vaultId: vectors.vaultId, atLeastEpoch: vectors.epoch });
  const hers = await openVault({ grant: vectors.grants.mikeyToJayanti, identity: her, trusted: [me.member] });
  assert.equal(hers.epoch, vectors.epoch);
  for (const vault of [mine, hers]) {
    for (const { value, sealed } of vectors.items) assert.deepEqual(await open(vault, sealed, { id: sealed.id, version: sealed.version }), value);
  }
});

test("a separate implementation opens what the library seals", async () => {
  const passphrase = "written by the library itself";
  const mikey = await createIdentity({ memberId: "mikey", passphrase });
  const jayanti = await createIdentity({ memberId: "jayanti", passphrase });
  // The private key, by passphrase and by recovery code, is the same key.
  const byPassphrase = reference.privateKeyOf(mikey.record, { passphrase });
  assert.deepEqual(reference.privateKeyOf(mikey.record, { recoveryCode: mikey.recoveryCode }), byPassphrase);
  assert.equal(reference.fingerprint(mikey.identity.member), await fingerprint(mikey.identity.member));

  const { vault, grant } = await createVault({ vaultId: "cross", identity: mikey.identity });
  const shared = await grantAccess({ vault, to: jayanti.identity.member });
  // Both grants hold the same 32-byte vault key.
  const vaultKey = reference.vaultKeyOf(grant, byPassphrase);
  assert.equal(vaultKey.length, 32);
  assert.deepEqual(reference.vaultKeyOf(shared, reference.privateKeyOf(jayanti.record, { passphrase })), vaultKey);

  const value = { name: "KIT_READ_TOKEN", value: "ghp_not-a-real-token", note: "" };
  const sealed = await seal(vault, { id: "s1", version: 7, value });
  assert.deepEqual(reference.valueOf(sealed, vaultKey), value);
  // And back: an item the other implementation seals under that key opens in the library.
  assert.deepEqual(await open(vault, reference.makeItem(vaultKey, "cross", 1, "s2", 1, value), { id: "s2" }), value);
});
