import assert from "node:assert/strict";
import { test } from "node:test";
import { encodeContext, fromBase32, fromBase64Url, toBase32, toBase64Url } from "../src/bytes.js";
import { VaultError } from "../src/index.js";

const hex = (/** @type {Uint8Array} */ bytes) => Buffer.from(bytes).toString("hex");

test("base64url round-trips and has one spelling for each value", () => {
  for (const length of [0, 1, 2, 3, 16, 31, 32, 65]) {
    const bytes = crypto.getRandomValues(new Uint8Array(length));
    assert.deepEqual(fromBase64Url(toBase64Url(bytes), { what: "x", length }), bytes);
  }
  // "QQ" and "QR" decode to the same byte in a lenient decoder: only the first is canonical.
  assert.deepEqual(fromBase64Url("QQ", { what: "x", length: 1 }), new Uint8Array([0x41]));
  for (const bad of ["QR", "QQ==", "Q+", "Q/", "Q", "QQ ", 5, null]) {
    assert.throws(() => fromBase64Url(bad, { what: "x", max: 8 }), VaultError, String(bad));
  }
  assert.throws(() => fromBase64Url("QUFB", { what: "x", length: 2 }), /must be 2 bytes/);
  assert.throws(() => fromBase64Url("A".repeat(400), { what: "x", max: 8 }), (error) => error instanceof VaultError && error.code === "too-large");
});

test("context encoding never gives two lists the same bytes", () => {
  const seen = new Set();
  const lists = [[], [""], ["", ""], ["ab"], ["a", "b"], ["a", "b", ""], ["", "ab"], ["ab", ""], ["a\u0000b"], ["é"], ["é"]];
  for (const list of lists) seen.add(hex(encodeContext(list)));
  assert.equal(seen.size, lists.length);
  assert.equal(hex(encodeContext(["a", "bc"])), "00000002" + "00000001" + "61" + "00000002" + "6263");
});

test("base32 round-trips, forgives case and look-alikes, and refuses a second spelling", () => {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  const text = toBase32(bytes);
  assert.equal(text.length, 52);
  assert.match(text, /^[0-9A-HJKMNP-TV-Z]+$/);
  assert.deepEqual(fromBase32(text, 32), bytes);
  assert.deepEqual(fromBase32(text.toLowerCase().replace(/1/g, "l").replace(/0/g, "o"), 32), bytes);
  assert.equal(fromBase32(text.slice(1), 32), null);
  assert.equal(fromBase32(text.slice(0, 51) + "U", 32), null, "U is not in the alphabet");
  // 52 characters hold 260 bits; the last 4 must be zero.
  const last = "0123456789ABCDEFGHJKMNPQRSTVWXYZ".indexOf(/** @type {string} */ (text[51]));
  assert.equal(last % 16, 0);
  assert.equal(fromBase32(text.slice(0, 51) + "0123456789ABCDEFGHJKMNPQRSTVWXYZ"[last + 1], 32), null);
  assert.equal(toBase32(new Uint8Array([0xff, 0xff, 0xff]), 10), "ZZ");
});
