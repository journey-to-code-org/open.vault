// Bytes, text and the two encodings the envelopes use. Nothing here is
// secret-dependent in a way that matters: these encode public envelope
// fields, and keys only on their way into Web Crypto.
import { refuse } from "./errors.js";

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });

/** @param {string} text */
export const utf8 = (text) => encoder.encode(text);

/** @param {Uint8Array} bytes */
export function fromUtf8(bytes) {
  try {
    return decoder.decode(bytes);
  } catch {
    return refuse("malformed", "The text is not valid UTF-8.");
  }
}

/** @param {number} length */
export function randomBytes(length) {
  return globalThis.crypto.getRandomValues(new Uint8Array(length));
}

/** Overwrites bytes with zeros. Best effort: the engine may hold copies. */
export function wipe(/** @type {Uint8Array | null | undefined} */ bytes) {
  if (bytes) bytes.fill(0);
}

/** @param {...Uint8Array} parts */
export function concat(...parts) {
  const out = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  let at = 0;
  for (const part of parts) {
    out.set(part, at);
    at += part.length;
  }
  return out;
}

/** @param {Uint8Array} bytes */
export function toBase64Url(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) binary += String.fromCharCode(/** @type {number} */ (bytes[i]));
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/**
 * Decodes unpadded base64url. Refuses anything that is not the one
 * canonical spelling of its bytes, so an envelope has one form.
 * @param {unknown} text
 * @param {{ what: string, length?: number, max?: number }} rule
 */
export function fromBase64Url(text, rule) {
  if (typeof text !== "string" || !/^[A-Za-z0-9_-]*$/.test(text)) return refuse("malformed", `${rule.what} is not base64url.`);
  const max = rule.length ?? rule.max ?? 0;
  if (text.length > Math.ceil((max * 4) / 3) + 2) return refuse("too-large", `${rule.what} is too long.`);
  if (text.length % 4 === 1) return refuse("malformed", `${rule.what} is not base64url.`);
  const binary = atob(text.replace(/-/g, "+").replace(/_/g, "/"));
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  if (toBase64Url(bytes) !== text) return refuse("malformed", `${rule.what} is not canonical base64url.`);
  if (rule.length !== undefined && bytes.length !== rule.length) return refuse("malformed", `${rule.what} must be ${rule.length} bytes.`);
  if (rule.max !== undefined && bytes.length > rule.max) return refuse("too-large", `${rule.what} is too long.`);
  return bytes;
}

/**
 * Encodes a list of strings so that no two different lists give the same
 * bytes: a count, then each string's byte length and bytes. Used for the
 * authenticated data of every envelope.
 * @param {readonly string[]} parts
 */
export function encodeContext(parts) {
  /** @type {Uint8Array[]} */
  const chunks = [uint32(parts.length)];
  for (const part of parts) {
    const bytes = utf8(part);
    chunks.push(uint32(bytes.length), bytes);
  }
  return concat(...chunks);
}

/** @param {number} value */
export function uint32(value) {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, value, false);
  return out;
}

// Crockford base32: no I, L, O or U, so a code read aloud or typed from
// paper survives. Decoding takes either case, and I or L for 1, O for 0.
const ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/**
 * @param {Uint8Array} bytes
 * @param {number} [bits] how many leading bits to encode (default: all)
 */
export function toBase32(bytes, bits = bytes.length * 8) {
  let out = "";
  for (let at = 0; at < bits; at += 5) {
    let value = 0;
    for (let i = 0; i < 5; i += 1) {
      const bit = at + i;
      const on = bit < bits ? (/** @type {number} */ (bytes[bit >> 3]) >> (7 - (bit & 7))) & 1 : 0;
      value = (value << 1) | on;
    }
    out += ALPHABET[value];
  }
  return out;
}

/**
 * @param {string} text already stripped of separators
 * @param {number} length how many bytes it must hold
 */
export function fromBase32(text, length) {
  const clean = text.toUpperCase().replace(/[IL]/g, "1").replace(/O/g, "0");
  if (clean.length !== Math.ceil((length * 8) / 5)) return null;
  const out = new Uint8Array(length);
  let bit = 0;
  for (const char of clean) {
    const value = ALPHABET.indexOf(char);
    if (value < 0) return null;
    for (let i = 4; i >= 0; i -= 1) {
      const on = (value >> i) & 1;
      if (bit < length * 8) {
        if (on) out[bit >> 3] = /** @type {number} */ (out[bit >> 3]) | (1 << (7 - (bit & 7)));
      } else if (on) {
        return null; // padding bits must be zero: one spelling per code
      }
      bit += 1;
    }
  }
  return out;
}

/** @param {string} text @param {number} size */
export function grouped(text, size) {
  return (text.match(new RegExp(`.{1,${size}}`, "g")) ?? []).join("-");
}
