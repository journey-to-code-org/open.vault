// Two checks that the format is what docs/DESIGN.md says, not only
// something the library agrees with itself about:
//   1. The library opens fixed vectors made by a separate implementation.
//   2. That implementation opens what the library seals.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { checkpointCode, createIdentity, createVault, fingerprint, FORMAT_VERSION, grantAccess, open, openFile, openManifest, openVault, seal, sealFile, unlockIdentity, updateManifest } from "../src/index.js";
import * as reference from "./reference.js";

const vectors = JSON.parse(readFileSync(new URL("./vectors.json", import.meta.url), "utf8"));

test("the library opens the fixed vectors", async () => {
  assert.equal(vectors.format, FORMAT_VERSION);
  const [mikey, jayanti] = vectors.members;
  for (const one of vectors.members) {
    assert.equal(await fingerprint(one.record), one.fingerprint);
    assert.equal((await unlockIdentity(one.record, { recoveryCode: one.recoveryCode })).publicKey, one.record.publicKey);
  }
  // An identity with no passphrase at all: its passkey or its recovery code opens it.
  const keyed = vectors.passkeyMember;
  const passkey = { credentialId: keyed.passkey.credentialId, secret: new Uint8Array(Buffer.from(keyed.passkey.secret, "base64url")) };
  assert.equal(keyed.record.passphrase, undefined);
  assert.equal(await fingerprint(keyed.record), keyed.fingerprint);
  assert.equal((await unlockIdentity(keyed.record, { passkey })).publicKey, keyed.record.publicKey);
  assert.equal((await unlockIdentity(keyed.record, { recoveryCode: keyed.recoveryCode })).publicKey, keyed.record.publicKey);
  const me = await unlockIdentity(mikey.record, { passphrase: mikey.passphrase });
  const her = await unlockIdentity(jayanti.record, { passphrase: jayanti.passphrase });
  const mine = await openVault({ grant: vectors.grants.mikeyToMikey, identity: me, vaultId: vectors.vaultId, atLeastEpoch: vectors.epoch });
  const hers = await openVault({ grant: vectors.grants.mikeyToJayanti, identity: her, trusted: [me.member] });
  assert.equal(hers.epoch, vectors.epoch);
  for (const vault of [mine, hers]) {
    for (const { value, sealed } of vectors.items) assert.deepEqual(await open(vault, sealed, { id: sealed.id, version: sealed.version }), value);
    for (const { bytes, sealed, body } of vectors.files) assert.deepEqual(await openFile(vault, sealed, new Uint8Array(Buffer.from(body, "base64url")), { id: sealed.id, version: sealed.version }), new Uint8Array(Buffer.from(bytes, "base64url")));
    // The manifest lists exactly those items, and each opens against it.
    const manifest = await openManifest(vault, vectors.manifest.sealed, { checkpoint: vectors.manifest.checkpoint });
    assert.equal(manifest.serial, vectors.manifest.serial);
    assert.deepEqual(manifest.checkpoint, vectors.manifest.checkpoint);
    assert.equal(await checkpointCode(manifest.checkpoint), vectors.manifest.code);
    assert.deepEqual(Object.fromEntries(manifest.ids().map((id) => [id, manifest.versionOf(id)])), vectors.manifest.items);
    for (const { value, sealed } of vectors.items) assert.deepEqual(await open(vault, sealed, { id: sealed.id, manifest }), value);
    await assert.rejects(openManifest(vault, vectors.manifest.sealed, { checkpoint: { ...vectors.manifest.checkpoint, serial: vectors.manifest.serial + 1 } }), { code: "rolled-back" });
    await assert.rejects(openManifest(vault, vectors.manifest.sealed, { checkpoint: { ...vectors.manifest.checkpoint, digest: vectors.items[0].sealed.salt } }), { code: "forked" });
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
  // And by a passkey, on an identity the library made with no passphrase.
  const passkey = { credentialId: "Y3JlZGVudGlhbC1pZA", secret: globalThis.crypto.getRandomValues(new Uint8Array(32)) };
  const keyed = await createIdentity({ memberId: "keyed", passkey });
  assert.deepEqual(reference.privateKeyOf(keyed.record, { passkey }), reference.privateKeyOf(keyed.record, { recoveryCode: keyed.recoveryCode }));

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

  // The same both ways for a file.
  const bytes = new Uint8Array(Buffer.from("%PDF-1.7 cross-check"));
  const file = await sealFile(vault, { id: "f1", version: 2, bytes });
  assert.deepEqual(new Uint8Array(reference.fileBytesOf(file.sealed, file.body, vaultKey)), bytes);
  const theirFile = reference.makeFile(vaultKey, "cross", 1, "f2", 1, Buffer.from(bytes));
  assert.deepEqual(await openFile(vault, /** @type {any} */ (theirFile.sealed), new Uint8Array(Buffer.from(theirFile.body, "base64url")), { id: "f2" }), bytes);

  // The same both ways for a manifest.
  const { sealed: sealedManifest } = await updateManifest(vault, null, { set: { s1: 7, s2: 1, "10": 2 } });
  assert.deepEqual(reference.listingOf(sealedManifest, vaultKey), { s1: 7, s2: 1, 10: 2 });
  const theirs = await openManifest(vault, reference.makeManifest(vaultKey, "cross", 1, 4, { s2: 1, s1: 7 }), { checkpoint: null });
  assert.equal(theirs.serial, 4);
  assert.deepEqual(theirs.ids(), ["s1", "s2"]);
  assert.deepEqual(await open(vault, sealed, { id: "s1", manifest: theirs }), value);
  // Both name a stored manifest the same way.
  const { manifest: made } = await updateManifest(vault, null, { set: { s1: 7 } });
  const stored = await updateManifest(vault, made, { set: { s1: 8 } });
  assert.deepEqual(reference.checkpointOf(stored.sealed).checkpoint, stored.manifest.checkpoint);
  assert.equal(reference.checkpointOf(stored.sealed).code, await checkpointCode(stored.manifest.checkpoint));
});
