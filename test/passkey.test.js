// Passkeys: a third way to unlock an identity, with nothing to guess.
import assert from "node:assert/strict";
import { before, test } from "node:test";
import { addPasskey, changePassphrase, createIdentity, createVault, generatePassphrase, passkeyPrfInput, removePassphrase, removePasskey, replaceRecoveryCode, unlockIdentity, VaultError } from "../src/index.js";

const PASSPHRASE = "harbor lantern quartz meadow";
/** @param {string} code */
const refused = (code) => (/** @type {unknown} */ error) => error instanceof VaultError && error.code === code;
/** @template T @param {T} value @returns {T} */
const copy = (value) => JSON.parse(JSON.stringify(value));
/** @param {string} text */
const flip = (text) => (text[0] === "A" ? "B" : "A") + text.slice(1);
/** A passkey as WebAuthn would hand it over. @param {string} name */
const passkeyNamed = (name) => ({ credentialId: Buffer.from(name).toString("base64url"), secret: globalThis.crypto.getRandomValues(new Uint8Array(32)) });

const phone = passkeyNamed("phone");
const laptop = passkeyNamed("laptop");
/** @type {Awaited<ReturnType<typeof createIdentity>>} */
let keyed;
/** @type {Awaited<ReturnType<typeof createIdentity>>} */
let typed;

before(async () => {
  keyed = await createIdentity({ memberId: "keyed", passkey: phone });
  typed = await createIdentity({ memberId: "typed", passphrase: PASSPHRASE });
});

test("the PRF input is fixed, and a fresh copy each time", () => {
  const input = passkeyPrfInput();
  assert.equal(Buffer.from(input).toString("utf8"), "open.vault/identity/passkey/v1");
  input.fill(0);
  assert.equal(Buffer.from(passkeyPrfInput()).toString("utf8"), "open.vault/identity/passkey/v1");
});

test("an identity made with a passkey has no passphrase box, and nothing secret in its record", async () => {
  const { record, identity, recoveryCode } = keyed;
  assert.deepEqual(Object.keys(record), ["v", "type", "memberId", "publicKey", "passkeys", "recovery"]);
  assert.equal(record.passkeys?.length, 1);
  assert.deepEqual(Object.keys(/** @type {object} */ (record.passkeys?.[0])).sort(), ["credentialId", "ct", "nonce", "salt"]);
  assert.equal(record.passkeys?.[0]?.credentialId, phone.credentialId);
  assert.ok(!JSON.stringify(record).includes(Buffer.from(phone.secret).toString("base64url")));
  assert.equal(identity.locked, false);
  // The caller's bytes are not touched.
  assert.ok(phone.secret.some((byte) => byte !== 0));

  assert.equal((await unlockIdentity(copy(record), { passkey: phone })).publicKey, record.publicKey);
  assert.equal((await unlockIdentity(record, { recoveryCode })).publicKey, record.publicKey);
  // An ArrayBuffer, which is what WebAuthn hands over, works as well.
  const asBuffer = /** @type {ArrayBuffer} */ (phone.secret.buffer.slice(0));
  assert.equal((await unlockIdentity(record, { passkey: { credentialId: phone.credentialId, secret: asBuffer } })).publicKey, record.publicKey);
  // It can use a vault like any other.
  assert.equal((await createVault({ vaultId: "keyed", identity })).vault.epoch, 1);
  // There is no passphrase to try.
  await assert.rejects(unlockIdentity(record, { passphrase: PASSPHRASE }), refused("unlock-failed"));
});

test("a passphrase, a passkey or both; never neither", async () => {
  await assert.rejects(createIdentity(/** @type {any} */ ({ memberId: "none" })), refused("invalid-argument"));
  const both = await createIdentity({ memberId: "both", passphrase: PASSPHRASE, passkey: laptop });
  assert.deepEqual(Object.keys(both.record), ["v", "type", "memberId", "publicKey", "passphrase", "passkeys", "recovery"]);
  for (const credential of [{ passphrase: PASSPHRASE }, { passkey: laptop }, { recoveryCode: both.recoveryCode }]) assert.equal((await unlockIdentity(both.record, credential)).memberId, "both");
  // A record made with a passphrase only is exactly what 0.1.0 made.
  assert.deepEqual(Object.keys(typed.record), ["v", "type", "memberId", "publicKey", "passphrase", "recovery"]);
});

test("the wrong secret, the wrong credential or a moved box doesn't unlock, and doesn't say why", async () => {
  const { record } = keyed;
  const box = /** @type {NonNullable<typeof record.passkeys>[number]} */ (record.passkeys?.[0]);
  await assert.rejects(unlockIdentity(record, { passkey: { ...phone, secret: laptop.secret } }), refused("unlock-failed"));
  await assert.rejects(unlockIdentity(record, { passkey: { ...phone, credentialId: laptop.credentialId } }), refused("unlock-failed"));
  // The server relabels the box as another credential: the id is bound in.
  const relabelled = { ...record, passkeys: [{ ...box, credentialId: laptop.credentialId }] };
  await assert.rejects(unlockIdentity(relabelled, { passkey: { ...phone, credentialId: laptop.credentialId } }), refused("unlock-failed"));
  // The box moved onto someone else's record, or under another member id or key.
  const other = await createIdentity({ memberId: "other", passkey: laptop });
  await assert.rejects(unlockIdentity({ ...other.record, passkeys: [box] }, { passkey: phone }), refused("unlock-failed"));
  await assert.rejects(unlockIdentity({ ...record, memberId: "renamed" }, { passkey: phone }), refused("unlock-failed"));
  await assert.rejects(unlockIdentity({ ...record, publicKey: other.record.publicKey }, { passkey: phone }), refused("unlock-failed"));
  for (const field of /** @type {const} */ (["salt", "nonce", "ct"])) await assert.rejects(unlockIdentity({ ...record, passkeys: [{ ...box, [field]: flip(box[field]) }] }, { passkey: phone }), refused("unlock-failed"), field);
  // The passkey box is not the recovery box, though both are sealed under 32 random bytes.
  await assert.rejects(unlockIdentity({ ...record, passkeys: [{ credentialId: phone.credentialId, ...record.recovery }] }, { passkey: phone }), refused("unlock-failed"));
  await assert.rejects(unlockIdentity({ ...record, recovery: { salt: box.salt, nonce: box.nonce, ct: box.ct } }, { recoveryCode: keyed.recoveryCode }), refused("unlock-failed"));
});

test("a passkey that isn't one is refused before any key work", async () => {
  const bad = [null, {}, "passkey", { credentialId: phone.credentialId }, { secret: phone.secret }, { ...phone, secret: new Uint8Array(31) }, { ...phone, secret: new Uint8Array(33) }, { ...phone, secret: "x".repeat(32) }, { ...phone, secret: Array.from(phone.secret) }, { ...phone, credentialId: "" }, { ...phone, credentialId: "not base64url!" }, { ...phone, credentialId: "A".repeat(1400) }, { ...phone, credentialId: 5 }];
  for (const passkey of bad) {
    await assert.rejects(unlockIdentity(keyed.record, { passkey: /** @type {any} */ (passkey) }), refused("invalid-argument"), JSON.stringify(passkey));
    await assert.rejects(createIdentity({ memberId: "bad", passkey: /** @type {any} */ (passkey) }), refused("invalid-argument"));
    await assert.rejects(addPasskey(typed.record, { passphrase: PASSPHRASE }, /** @type {any} */ (passkey)), refused("invalid-argument"));
  }
  await assert.rejects(unlockIdentity(keyed.record, /** @type {any} */ ({})), refused("invalid-argument"));
});

test("malformed passkey lists in a record are refused", async () => {
  const { record } = keyed;
  const box = /** @type {NonNullable<typeof record.passkeys>[number]} */ (record.passkeys?.[0]);
  const lists = [[], "boxes", {}, [null], [{ ...box, credentialId: "" }], [{ ...box, credentialId: "!" }], [box, box], [{ credentialId: box.credentialId }], [{ ...box, salt: "short" }], Array.from({ length: 17 }, (_, i) => ({ ...box, credentialId: Buffer.from(`k${i}`).toString("base64url") }))];
  for (const passkeys of lists) await assert.rejects(unlockIdentity(/** @type {any} */ ({ ...record, passkeys }), { passkey: phone }), refused("malformed"), JSON.stringify(passkeys).slice(0, 60));
  await assert.rejects(unlockIdentity(/** @type {any} */ ({ ...typed.record, passphrase: null }), { passphrase: PASSPHRASE }), refused("malformed"));
});

test("adding passkeys: needs a way in, replaces a same-named one, and stops at sixteen", async () => {
  await assert.rejects(addPasskey(typed.record, { passphrase: "not the passphrase at all" }, phone), refused("unlock-failed"));
  let record = await addPasskey(typed.record, { passphrase: PASSPHRASE }, phone);
  record = await addPasskey(record, { passkey: phone }, laptop);
  record = await addPasskey(record, { recoveryCode: typed.recoveryCode }, laptop);
  assert.deepEqual(record.passkeys?.map((one) => one.credentialId), [phone.credentialId, laptop.credentialId]);
  for (const credential of [{ passphrase: PASSPHRASE }, { passkey: phone }, { passkey: laptop }, { recoveryCode: typed.recoveryCode }]) assert.equal((await unlockIdentity(record, credential)).publicKey, typed.record.publicKey);
  // The record handed in is not changed.
  assert.equal(typed.record.passkeys, undefined);

  // Re-registering the same credential with a new secret replaces its box.
  const rekeyed = { credentialId: phone.credentialId, secret: globalThis.crypto.getRandomValues(new Uint8Array(32)) };
  const replaced = await addPasskey(record, { passkey: laptop }, rekeyed);
  assert.equal(replaced.passkeys?.length, 2);
  await assert.rejects(unlockIdentity(replaced, { passkey: phone }), refused("unlock-failed"));
  assert.equal((await unlockIdentity(replaced, { passkey: rekeyed })).memberId, "typed");

  let full = record;
  for (let i = 0; i < 14; i += 1) full = await addPasskey(full, { passkey: phone }, passkeyNamed(`extra-${i}`));
  assert.equal(full.passkeys?.length, 16);
  await assert.rejects(addPasskey(full, { passkey: phone }, passkeyNamed("one-too-many")), refused("invalid-argument"));
});

test("removing a passkey, and never the last way in", async () => {
  const two = await addPasskey(keyed.record, { passkey: phone }, laptop);
  const one = removePasskey(two, phone.credentialId);
  assert.deepEqual(one.passkeys?.map((box) => box.credentialId), [laptop.credentialId]);
  await assert.rejects(unlockIdentity(one, { passkey: phone }), refused("unlock-failed"));
  assert.equal((await unlockIdentity(one, { passkey: laptop })).memberId, "keyed");
  assert.throws(() => removePasskey(one, laptop.credentialId), refused("invalid-argument"));
  assert.throws(() => removePasskey(one, phone.credentialId), refused("invalid-argument"));
  assert.throws(() => removePasskey(one, /** @type {any} */ (undefined)), refused("invalid-argument"));
  // With a passphrase as well, the last passkey can go, and the record is as it began.
  const withKey = await addPasskey(typed.record, { passphrase: PASSPHRASE }, phone);
  assert.deepEqual(removePasskey(withKey, phone.credentialId), typed.record);
});

test("removing the passphrase leaves nothing to guess, and needs a passkey first", async () => {
  assert.throws(() => removePassphrase(typed.record), refused("invalid-argument"));
  assert.throws(() => removePassphrase(keyed.record), refused("invalid-argument"));
  const withKey = await addPasskey(typed.record, { passphrase: PASSPHRASE }, phone);
  const bare = removePassphrase(withKey);
  assert.deepEqual(Object.keys(bare), ["v", "type", "memberId", "publicKey", "passkeys", "recovery"]);
  await assert.rejects(unlockIdentity(bare, { passphrase: PASSPHRASE }), refused("unlock-failed"));
  for (const credential of [{ passkey: phone }, { recoveryCode: typed.recoveryCode }]) assert.equal((await unlockIdentity(bare, credential)).publicKey, typed.record.publicKey);
  // The stated limit: the record as it was still opens with the old passphrase, to the same key.
  assert.equal((await unlockIdentity(withKey, { passphrase: PASSPHRASE })).publicKey, bare.publicKey);
});

test("a passkey sets a first passphrase and replaces the recovery code", async () => {
  const passphrase = generatePassphrase();
  const withPassphrase = await changePassphrase(keyed.record, { passkey: phone }, passphrase);
  assert.deepEqual(Object.keys(withPassphrase), ["v", "type", "memberId", "publicKey", "passphrase", "passkeys", "recovery"]);
  assert.equal((await unlockIdentity(withPassphrase, { passphrase })).memberId, "keyed");
  assert.equal((await unlockIdentity(withPassphrase, { passkey: phone })).memberId, "keyed");
  const replaced = await replaceRecoveryCode(keyed.record, { passkey: phone });
  await assert.rejects(unlockIdentity(replaced.record, { recoveryCode: keyed.recoveryCode }), refused("unlock-failed"));
  assert.equal((await unlockIdentity(replaced.record, { recoveryCode: replaced.recoveryCode })).memberId, "keyed");
  assert.equal((await unlockIdentity(replaced.record, { passkey: phone })).memberId, "keyed");
});
