import assert from "node:assert/strict";
import { before, test } from "node:test";
import { changePassphrase, createIdentity, fingerprint, replaceRecoveryCode, unlockIdentity, VaultError } from "../src/index.js";

const PASSPHRASE = "harbor lantern quartz meadow";
/** @param {string} code */
const refused = (code) => (/** @type {unknown} */ error) => error instanceof VaultError && error.code === code;
/** @template T @param {T} value @returns {T} */
const copy = (value) => JSON.parse(JSON.stringify(value));

/** @type {Awaited<ReturnType<typeof createIdentity>>} */
let mikey;
before(async () => {
  mikey = await createIdentity({ memberId: "mikey", passphrase: PASSPHRASE });
});

test("a new identity: a record safe to store, a recovery code, and an unlocked identity", async () => {
  const { record, recoveryCode, identity } = mikey;
  assert.equal(record.v, 1);
  assert.equal(record.type, "identity");
  assert.equal(record.memberId, "mikey");
  assert.equal(record.passphrase.kdf, "pbkdf2-sha256");
  assert.equal(record.passphrase.iterations, 600_000);
  assert.match(recoveryCode, /^([0-9A-HJKMNP-TV-Z]{4}-){12}[0-9A-HJKMNP-TV-Z]{4}$/);
  assert.equal(identity.memberId, "mikey");
  assert.equal(identity.publicKey, record.publicKey);
  assert.equal(identity.locked, false);
  // Nothing secret is in the record or on the identity object.
  const stored = JSON.stringify(record);
  assert.ok(!stored.includes(PASSPHRASE) && !stored.includes(recoveryCode.replace(/-/g, "")));
  assert.deepEqual(Object.keys(identity).sort(), ["memberId", "publicKey"]);
  assert.equal(JSON.stringify(identity), JSON.stringify({ memberId: "mikey", publicKey: record.publicKey }));
  // The record survives a trip through JSON, as it will through a database.
  assert.equal((await unlockIdentity(copy(record), { passphrase: PASSPHRASE })).publicKey, record.publicKey);
});

test("the passphrase or the recovery code unlocks; anything else doesn't, and doesn't say why", async () => {
  const { record, recoveryCode } = mikey;
  assert.equal((await unlockIdentity(record, { recoveryCode })).memberId, "mikey");
  assert.equal((await unlockIdentity(record, { recoveryCode: recoveryCode.toLowerCase().replace(/-/g, " ") })).memberId, "mikey");
  assert.equal((await unlockIdentity(record, { passphrase: "harbor lantern quartz meadow" })).memberId, "mikey");
  const wrongs = [{ passphrase: "harbor lantern quartz meadoW" }, { passphrase: "short" }, { passphrase: "x".repeat(5000) }, { recoveryCode: "0".repeat(52) }, { recoveryCode: "nonsense" }, { recoveryCode: recoveryCode.slice(5) }];
  /** @type {string[]} */
  const messages = [];
  for (const wrong of wrongs) {
    await assert.rejects(unlockIdentity(record, wrong), (error) => {
      messages.push(/** @type {Error} */ (error).message);
      return refused("unlock-failed")(error);
    });
  }
  assert.equal(new Set(messages).size, 1);
  await assert.rejects(unlockIdentity(record, {}), refused("invalid-argument"));
});

test("short passphrases are refused, counted in characters after normalising", async () => {
  await assert.rejects(createIdentity({ memberId: "a", passphrase: "fifteen chars!!" }), refused("passphrase-too-short"));
  await assert.rejects(createIdentity({ memberId: "a", passphrase: "é".repeat(15) }), refused("passphrase-too-short"));
  await assert.rejects(createIdentity({ memberId: "a", passphrase: 12345678901234567890 }), refused("invalid-argument"));
  await assert.rejects(createIdentity({ memberId: "has space", passphrase: PASSPHRASE }), refused("invalid-argument"));
  // Two spellings of the same characters are one passphrase.
  const made = await createIdentity({ memberId: "a", passphrase: "café café café café" });
  assert.equal((await unlockIdentity(made.record, { passphrase: "café café café café" })).memberId, "a");
});

test("a record whose claims were changed no longer unlocks", async () => {
  const { record, recoveryCode } = mikey;
  const other = await createIdentity({ memberId: "jayanti", passphrase: PASSPHRASE });
  // A server swapping in another member id or public key: both are bound into each wrapper.
  for (const change of [{ memberId: "jayanti" }, { publicKey: other.record.publicKey }]) {
    const forged = { ...copy(record), ...change };
    await assert.rejects(unlockIdentity(forged, { passphrase: PASSPHRASE }), refused("unlock-failed"));
    await assert.rejects(unlockIdentity(forged, { recoveryCode }), refused("unlock-failed"));
  }
  // One wrapper can't stand in for the other.
  const crossed = copy(record);
  crossed.recovery = { salt: record.passphrase.salt, nonce: record.passphrase.nonce, ct: record.passphrase.ct };
  await assert.rejects(unlockIdentity(crossed, { recoveryCode }), refused("unlock-failed"));
  // Each changed byte of the sealed key is caught.
  const flipped = copy(record);
  flipped.passphrase.ct = (flipped.passphrase.ct[0] === "A" ? "B" : "A") + flipped.passphrase.ct.slice(1);
  await assert.rejects(unlockIdentity(flipped, { passphrase: PASSPHRASE }), refused("unlock-failed"));
});

test("a record can't lower the cost of guessing, or hang the page", async () => {
  const { record } = mikey;
  for (const iterations of [1, 1000, 599_999, 10_000_001, 1e12, 600_000.5, "600000", null]) {
    const forged = copy(record);
    forged.passphrase.iterations = iterations;
    await assert.rejects(unlockIdentity(forged, { passphrase: PASSPHRASE }), refused("unsupported"), String(iterations));
  }
  const kdf = copy(record);
  kdf.passphrase.kdf = "md5";
  await assert.rejects(unlockIdentity(kdf, { passphrase: PASSPHRASE }), refused("unsupported"));
});

test("malformed records are refused before any key work", async () => {
  const { record } = mikey;
  const cases = [
    [null, "malformed"],
    ["text", "malformed"],
    [[], "malformed"],
    [{ ...copy(record), type: "grant" }, "malformed"],
    [{ ...copy(record), v: 2 }, "unsupported"],
    [{ ...copy(record), publicKey: "AAAA" }, "malformed"],
    [{ ...copy(record), memberId: "" }, "malformed"],
    [{ ...copy(record), recovery: null }, "malformed"],
    [{ ...copy(record), passphrase: { ...record.passphrase, nonce: "AAAA" } }, "malformed"],
    [{ ...copy(record), passphrase: { ...record.passphrase, ct: "A".repeat(4000) } }, "too-large"],
    [{ ...copy(record), passphrase: { ...record.passphrase, kdfSalt: "AAAA" } }, "malformed"],
  ];
  for (const [value, code] of cases) {
    await assert.rejects(unlockIdentity(value, { passphrase: PASSPHRASE }), refused(/** @type {string} */ (code)), JSON.stringify(value)?.slice(0, 60));
  }
});

test("changing the passphrase: the old one stops, the recovery code carries on", async () => {
  const { record, recoveryCode } = mikey;
  const next = "a brand new passphrase for mikey";
  const changed = await changePassphrase(record, { passphrase: PASSPHRASE }, next);
  assert.equal(changed.publicKey, record.publicKey);
  assert.notEqual(changed.passphrase.kdfSalt, record.passphrase.kdfSalt);
  assert.deepEqual(changed.recovery, record.recovery);
  assert.equal((await unlockIdentity(changed, { passphrase: next })).memberId, "mikey");
  assert.equal((await unlockIdentity(changed, { recoveryCode })).memberId, "mikey");
  await assert.rejects(unlockIdentity(changed, { passphrase: PASSPHRASE }), refused("unlock-failed"));
  // A forgotten passphrase is replaced with the recovery code.
  const recovered = await changePassphrase(record, { recoveryCode }, next);
  assert.equal((await unlockIdentity(recovered, { passphrase: next })).memberId, "mikey");
  await assert.rejects(changePassphrase(record, { passphrase: "not the passphrase at all" }, next), refused("unlock-failed"));
  await assert.rejects(changePassphrase(record, { passphrase: PASSPHRASE }, "too short"), refused("passphrase-too-short"));
});

test("a new recovery code replaces the old one; there is always one", async () => {
  const { record, recoveryCode } = mikey;
  const made = await replaceRecoveryCode(record, { passphrase: PASSPHRASE });
  assert.notEqual(made.recoveryCode, recoveryCode);
  assert.deepEqual(made.record.passphrase, record.passphrase);
  assert.equal((await unlockIdentity(made.record, { recoveryCode: made.recoveryCode })).memberId, "mikey");
  assert.equal((await unlockIdentity(made.record, { passphrase: PASSPHRASE })).memberId, "mikey");
  await assert.rejects(unlockIdentity(made.record, { recoveryCode }), refused("unlock-failed"));
  await assert.rejects(replaceRecoveryCode(record, { recoveryCode: "0".repeat(52) }), refused("unlock-failed"));
});

test("fingerprints: the same for the same member, different for any other id or key", async () => {
  const other = await createIdentity({ memberId: "jayanti", passphrase: PASSPHRASE });
  const mine = await fingerprint(mikey.identity.member);
  assert.match(mine, /^([0-9A-HJKMNP-TV-Z]{5}-){3}[0-9A-HJKMNP-TV-Z]{5}$/);
  assert.equal(await fingerprint({ memberId: "mikey", publicKey: mikey.record.publicKey }), mine);
  assert.notEqual(await fingerprint(other.identity.member), mine);
  assert.notEqual(await fingerprint({ memberId: "jayanti", publicKey: mikey.record.publicKey }), mine, "the id is covered, not only the key");
  await assert.rejects(fingerprint({ memberId: "mikey" }), refused("invalid-argument"));
});
