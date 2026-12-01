// Checks on the plain values that go into and come out of envelopes.
import { fromBase64Url } from "./bytes.js";
import { refuse } from "./errors.js";

export const FORMAT = 1;
export const PUBLIC_KEY_BYTES = 65; // an uncompressed P-256 point
export const MAX_EPOCH = 2 ** 31 - 1;
const ID = /^[A-Za-z0-9._:-]{1,128}$/;

/** @typedef {{ memberId: string, publicKey: string }} Member */

/** @param {unknown} value @param {string} what @param {"invalid-argument" | "malformed"} [code] */
export function id(value, what, code = "invalid-argument") {
  if (typeof value !== "string" || !ID.test(value)) return refuse(code, `${what} must be 1 to 128 of the characters A-Z a-z 0-9 . _ : -`);
  return value;
}

/** @param {unknown} value @param {string} what @param {"invalid-argument" | "malformed"} [code] */
export function count(value, what, code = "invalid-argument") {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 1 || value > MAX_EPOCH) return refuse(code, `${what} must be a whole number from 1 to ${MAX_EPOCH}.`);
  return value;
}

/** @param {unknown} value @param {string} what @param {"invalid-argument" | "malformed"} [code] */
export function publicKey(value, what, code = "invalid-argument") {
  try {
    fromBase64Url(value, { what, length: PUBLIC_KEY_BYTES });
  } catch {
    return refuse(code, `${what} is not a public key.`);
  }
  return /** @type {string} */ (value);
}

/**
 * @param {unknown} value
 * @param {string} what
 * @param {"invalid-argument" | "malformed"} [code]
 * @returns {Member}
 */
export function member(value, what, code = "invalid-argument") {
  if (typeof value !== "object" || value === null) return refuse(code, `${what} is missing.`);
  const sent = /** @type {Record<string, unknown>} */ (value);
  return { memberId: id(sent["memberId"], `${what}'s member id`, code), publicKey: publicKey(sent["publicKey"], `${what}'s public key`, code) };
}

/** @param {Member} a @param {Member} b */
export const sameMember = (a, b) => a.memberId === b.memberId && a.publicKey === b.publicKey;

/**
 * An envelope of the right kind and a version this code reads.
 * @param {unknown} value
 * @param {string} type
 * @returns {Record<string, unknown>}
 */
export function envelope(value, type) {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return refuse("malformed", `That is not ${type === "item" || type === "identity" ? "an" : "a"} ${type} envelope.`);
  const sent = /** @type {Record<string, unknown>} */ (value);
  if (sent["type"] !== type) return refuse("malformed", `That is not ${type === "item" || type === "identity" ? "an" : "a"} ${type} envelope.`);
  if (sent["v"] !== FORMAT) return refuse("unsupported", `This ${type} envelope is version ${String(sent["v"])}; this library reads version ${FORMAT}.`);
  return sent;
}
