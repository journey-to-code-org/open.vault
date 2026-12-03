// The one sealing construction every envelope uses.
//
//   record key = HKDF-SHA-256(secret, salt = 32 fresh random bytes, info = purpose)
//   box        = AES-256-GCM(record key, nonce = 12 fresh random bytes,
//                            additional data = encodeContext([purpose, ...context]))
//
// Each box gets its own key, so no key ever seals two messages, and the
// purpose string keeps a key made for one job from opening another's box.
// Only Web Crypto primitives are used; none is written here.
import { encodeContext, fromBase64Url, randomBytes, toBase64Url, utf8 } from "./bytes.js";
import { refuse, VaultError } from "./errors.js";

const subtle = globalThis.crypto.subtle;
export const SALT_BYTES = 32;
export const NONCE_BYTES = 12;
export const TAG_BYTES = 16;

/** @typedef {{ salt: string, nonce: string, ct: string }} Box */

/**
 * Turns 32 secret bytes into a key that can only derive record keys. It
 * cannot be read back out.
 * @param {Uint8Array} secret
 */
export function secretKey(secret) {
  return subtle.importKey("raw", secret, "HKDF", false, ["deriveKey"]);
}

/**
 * @param {CryptoKey} secret
 * @param {Uint8Array} salt
 * @param {string} purpose
 * @param {KeyUsage[]} usages
 */
function recordKey(secret, salt, purpose, usages) {
  return subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt, info: utf8(purpose) }, secret, { name: "AES-GCM", length: 256 }, false, usages);
}

/**
 * @param {CryptoKey} secret from `secretKey`
 * @param {string} purpose
 * @param {readonly string[]} context bound in, not stored: the opener must supply the same
 * @param {Uint8Array} plaintext
 * @returns {Promise<Box>}
 */
export async function sealBox(secret, purpose, context, plaintext) {
  const { salt, nonce, ct } = await sealRaw(secret, purpose, context, plaintext);
  return { salt: toBase64Url(salt), nonce: toBase64Url(nonce), ct: toBase64Url(ct) };
}

/**
 * The box as bytes, for something too big to carry as text, such as a file.
 * The same construction as `sealBox`; `ct` includes the tag.
 * @param {CryptoKey} secret
 * @param {string} purpose
 * @param {readonly string[]} context
 * @param {Uint8Array} plaintext
 * @returns {Promise<{ salt: Uint8Array, nonce: Uint8Array, ct: Uint8Array }>}
 */
export async function sealRaw(secret, purpose, context, plaintext) {
  const salt = randomBytes(SALT_BYTES);
  const nonce = randomBytes(NONCE_BYTES);
  const key = await recordKey(secret, salt, purpose, ["encrypt"]);
  const ct = await subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: encodeContext([purpose, ...context]), tagLength: TAG_BYTES * 8 }, key, plaintext);
  return { salt, nonce, ct: new Uint8Array(ct) };
}

/**
 * Opens a box, or answers null. It never says why: a wrong key, a changed
 * byte and a wrong context all look the same.
 * @param {CryptoKey} secret
 * @param {string} purpose
 * @param {readonly string[]} context
 * @param {Box} box
 * @param {number} maxPlaintext
 * @returns {Promise<Uint8Array | null>}
 */
export async function openBox(secret, purpose, context, box, maxPlaintext) {
  return openRaw(secret, purpose, context, readBox(box, maxPlaintext));
}

/**
 * Opens a box given as bytes, already checked for shape and size, or
 * answers null, for the same reasons as `openBox`.
 * @param {CryptoKey} secret
 * @param {string} purpose
 * @param {readonly string[]} context
 * @param {{ salt: Uint8Array, nonce: Uint8Array, ct: Uint8Array }} box
 * @returns {Promise<Uint8Array | null>}
 */
export async function openRaw(secret, purpose, context, { salt, nonce, ct }) {
  if (ct.length < TAG_BYTES) return refuse("malformed", "The ciphertext is too short.");
  const key = await recordKey(secret, salt, purpose, ["decrypt"]);
  try {
    return new Uint8Array(await subtle.decrypt({ name: "AES-GCM", iv: nonce, additionalData: encodeContext([purpose, ...context]), tagLength: TAG_BYTES * 8 }, key, ct));
  } catch (error) {
    if (error instanceof VaultError) throw error;
    return null;
  }
}

/**
 * Checks a box's shape and sizes before any key touches it.
 * @param {unknown} box
 * @param {number} maxPlaintext
 */
export function readBox(box, maxPlaintext) {
  if (typeof box !== "object" || box === null) return refuse("malformed", "The sealed box is missing.");
  const sent = /** @type {Record<string, unknown>} */ (box);
  const salt = fromBase64Url(sent["salt"], { what: "The salt", length: SALT_BYTES });
  const nonce = fromBase64Url(sent["nonce"], { what: "The nonce", length: NONCE_BYTES });
  const ct = fromBase64Url(sent["ct"], { what: "The ciphertext", max: maxPlaintext + TAG_BYTES });
  if (ct.length < TAG_BYTES) return refuse("malformed", "The ciphertext is too short.");
  return { salt, nonce, ct };
}
