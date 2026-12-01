import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";
import { createIdentity, generatePassphrase, MIN_PASSPHRASE_LENGTH, unlockIdentity, VaultError } from "../src/index.js";
import { WORDS } from "../src/words.js";

/** @param {string} code */
const refused = (code) => (/** @type {unknown} */ error) => error instanceof VaultError && error.code === code;

test("the word list is the published BIP-39 English list, unchanged", () => {
  assert.equal(WORDS.length, 2048);
  assert.equal(new Set(WORDS).size, 2048);
  assert.ok(Object.isFrozen(WORDS));
  for (const word of WORDS) assert.match(word, /^[a-z]{3,8}$/);
  // No two words share their first four letters.
  assert.equal(new Set(WORDS.map((word) => word.slice(0, 4))).size, 2048);
  // SHA-256 of english.txt as published in bitcoin/bips, bip-0039.
  assert.equal(createHash("sha256").update(`${WORDS.join("\n")}\n`).digest("hex"), "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda");
});

test("a generated passphrase is six words from the list, and long enough to use", () => {
  const passphrase = generatePassphrase();
  const words = passphrase.split(" ");
  assert.equal(words.length, 6);
  for (const word of words) assert.ok(WORDS.includes(word));
  assert.equal(passphrase, passphrase.normalize("NFKC"));
  // The shortest six words still clear the minimum length.
  assert.ok(6 * 3 + 5 >= MIN_PASSPHRASE_LENGTH);
  assert.equal(generatePassphrase({ words: 24 }).split(" ").length, 24);
  assert.equal(generatePassphrase({}).split(" ").length, 6);
});

test("generated passphrases differ, and every word can come up", () => {
  /** @type {Set<string>} */
  const whole = new Set();
  /** @type {Map<string, number>} */
  const seen = new Map();
  for (let i = 0; i < 4000; i += 1) {
    const passphrase = generatePassphrase({ words: 24 });
    whole.add(passphrase);
    for (const word of passphrase.split(" ")) seen.set(word, (seen.get(word) ?? 0) + 1);
  }
  assert.equal(whole.size, 4000);
  // 96,000 picks over 2,048 words: about 47 each. Every word turns up, and
  // none turns up wildly often, which a biased or truncated pick would fail.
  assert.equal(seen.size, 2048);
  const counts = [...seen.values()];
  assert.ok(Math.min(...counts) >= 15, `least common word came up ${Math.min(...counts)} times`);
  assert.ok(Math.max(...counts) <= 95, `most common word came up ${Math.max(...counts)} times`);
});

test("fewer than six words, or anything that isn't a count, is refused", () => {
  for (const words of [0, 1, 5, 25, 6.5, -6, Number.NaN, Infinity, "6", null]) {
    assert.throws(() => generatePassphrase(/** @type {any} */ ({ words })), refused("invalid-argument"), String(words));
  }
});

test("an identity made with a generated passphrase unlocks with it", async () => {
  const passphrase = generatePassphrase();
  const made = await createIdentity({ memberId: "generated", passphrase });
  assert.equal((await unlockIdentity(made.record, { passphrase })).publicKey, made.record.publicKey);
  await assert.rejects(unlockIdentity(made.record, { passphrase: generatePassphrase() }), refused("unlock-failed"));
});
