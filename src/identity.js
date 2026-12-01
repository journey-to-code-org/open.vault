// A person's identity: one P-256 key pair made on their device. The public
// half is what others wrap the vault key to. The private half is stored
// only sealed, twice: once under a key stretched from a passphrase, once
// under a key from a recovery code. Either opens it.
//
// The record this module makes is safe to hand to a server. The passphrase,
// the recovery code and the private key never leave the device.
import { fromBase32, fromBase64Url, grouped, randomBytes, toBase32, toBase64Url, utf8, wipe, encodeContext } from "./bytes.js";
import { envelope, FORMAT, id, member as readMember, publicKey as readPublicKey } from "./check.js";
import { refuse } from "./errors.js";
import { openBox, readBox, sealBox, secretKey } from "./seal.js";
import { WORDS } from "./words.js";

const subtle = globalThis.crypto.subtle;
const CURVE = { name: "ECDH", namedCurve: "P-256" };
const PASSPHRASE_PURPOSE = "open.vault/identity/passphrase/v1";
const RECOVERY_PURPOSE = "open.vault/identity/recovery/v1";
const FINGERPRINT_PURPOSE = "open.vault/fingerprint/v1";

export const KDF = "pbkdf2-sha256";
/** PBKDF2 rounds for a new passphrase wrapper, and the fewest an existing one may claim. */
export const PASSPHRASE_ITERATIONS = 600_000;
/** The most rounds a stored record may ask for, so a hostile record can't hang the page. */
export const MAX_PASSPHRASE_ITERATIONS = 10_000_000;
/** PBKDF2 is cheap to guess at on graphics cards, so short passphrases are refused. */
export const MIN_PASSPHRASE_LENGTH = 16;
const MAX_PASSPHRASE_LENGTH = 1024;
const PASSPHRASE_WORDS = 6;
const MAX_PASSPHRASE_WORDS = 24;
const KDF_SALT_BYTES = 16;
const RECOVERY_BYTES = 32;
const MAX_PRIVATE_KEY_BYTES = 512;
const FINGERPRINT_BITS = 100;

/**
 * @typedef {import("./check.js").Member} Member
 * @typedef {import("./seal.js").Box} Box
 * @typedef {{ kdf: "pbkdf2-sha256", iterations: number, kdfSalt: string } & Box} PassphraseWrapper
 * @typedef {{ v: 1, type: "identity", memberId: string, publicKey: string, passphrase: PassphraseWrapper, recovery: Box }} IdentityRecord
 * @typedef {{ passphrase: string } | { recoveryCode: string }} Credential
 */

/** @type {WeakMap<Identity, CryptoKey>} */
const privateKeys = new WeakMap();

/** An unlocked identity. Its private key can be used but not read out. */
export class Identity {
  /** @param {string} memberId @param {string} publicKey @param {CryptoKey} privateKey */
  constructor(memberId, publicKey, privateKey) {
    /** @readonly */ this.memberId = memberId;
    /** @readonly */ this.publicKey = publicKey;
    privateKeys.set(this, privateKey);
    Object.freeze(this);
  }
  /** This identity as others see it. @returns {Member} */
  get member() {
    return { memberId: this.memberId, publicKey: this.publicKey };
  }
  get locked() {
    return !privateKeys.has(this);
  }
  /** Drops the private key. Vaults opened with this identity can no longer grant access. */
  lock() {
    privateKeys.delete(this);
  }
}

/** For this package's own modules only: not exported from the entry point. */
export function privateKeyOf(/** @type {Identity} */ identity) {
  if (!(identity instanceof Identity)) return refuse("invalid-argument", "An unlocked identity is needed.");
  return privateKeys.get(identity) ?? refuse("locked", "This identity is locked.");
}

/** @param {unknown} passphrase */
function cleanPassphrase(passphrase) {
  if (typeof passphrase !== "string") return refuse("invalid-argument", "The passphrase must be text.");
  const clean = passphrase.normalize("NFKC");
  const length = [...clean].length;
  if (length < MIN_PASSPHRASE_LENGTH) return refuse("passphrase-too-short", `The passphrase must be at least ${MIN_PASSPHRASE_LENGTH} characters.`);
  if (length > MAX_PASSPHRASE_LENGTH) return refuse("invalid-argument", `The passphrase must be at most ${MAX_PASSPHRASE_LENGTH} characters.`);
  return clean;
}

/**
 * Makes a passphrase of random words, for the person to write down or keep
 * in a password manager. A passphrase someone thinks up is the weakest part
 * of an identity; one made here is not guessable. Each word is one of
 * 2,048, picked with 11 bits from the system's random source, so six words
 * are one of about 7 x 10^19 passphrases.
 * @param {{ words?: number }} [options] how many words: 6 (the default) to 24
 * @returns {string} lowercase words with single spaces between
 */
export function generatePassphrase(options) {
  const words = options?.words === undefined ? PASSPHRASE_WORDS : options.words;
  if (typeof words !== "number" || !Number.isSafeInteger(words) || words < PASSPHRASE_WORDS || words > MAX_PASSPHRASE_WORDS) {
    return refuse("invalid-argument", `A generated passphrase has ${PASSPHRASE_WORDS} to ${MAX_PASSPHRASE_WORDS} words.`);
  }
  const picks = globalThis.crypto.getRandomValues(new Uint16Array(words));
  try {
    // 2,048 is 2^11, so the low 11 bits of each pick choose a word evenly.
    return Array.from(picks, (pick) => WORDS[pick & 0x7ff]).join(" ");
  } finally {
    picks.fill(0);
  }
}

/**
 * The key a passphrase wrapper is sealed under.
 * @param {string} passphrase already cleaned
 * @param {Uint8Array} kdfSalt
 * @param {number} iterations
 */
async function passphraseKey(passphrase, kdfSalt, iterations) {
  const typed = utf8(passphrase);
  try {
    const base = await subtle.importKey("raw", typed, "PBKDF2", false, ["deriveBits"]);
    const stretched = new Uint8Array(await subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: kdfSalt, iterations }, base, 256));
    try {
      return await secretKey(stretched);
    } finally {
      wipe(stretched);
    }
  } finally {
    wipe(typed);
  }
}

/** @param {unknown} code @returns {Uint8Array | null} */
function recoveryBytes(code) {
  if (typeof code !== "string" || code.length > 200) return null;
  return fromBase32(code.replace(/[\s-]/g, ""), RECOVERY_BYTES);
}

/**
 * Makes a new identity. Answers the record to store, the recovery code to
 * show the person once, and the identity, unlocked.
 * @param {{ memberId: string, passphrase: string }} input
 * @returns {Promise<{ record: IdentityRecord, recoveryCode: string, identity: Identity }>}
 */
export async function createIdentity(input) {
  const memberId = id(input?.memberId, "The member id");
  const passphrase = cleanPassphrase(input?.passphrase);
  const pair = await subtle.generateKey(CURVE, true, ["deriveBits"]);
  const publicKey = toBase64Url(new Uint8Array(await subtle.exportKey("raw", pair.publicKey)));
  const pkcs8 = new Uint8Array(await subtle.exportKey("pkcs8", pair.privateKey));
  const code = randomBytes(RECOVERY_BYTES);
  try {
    const context = [memberId, publicKey];
    const passphraseWrapper = await wrapWithPassphrase(passphrase, context, pkcs8);
    const recovery = await wrapWithRecovery(code, context, pkcs8);
    /** @type {IdentityRecord} */
    const record = { v: FORMAT, type: "identity", memberId, publicKey, passphrase: passphraseWrapper, recovery };
    const privateKey = await subtle.importKey("pkcs8", pkcs8, CURVE, false, ["deriveBits"]);
    return { record, recoveryCode: grouped(toBase32(code), 4), identity: new Identity(memberId, publicKey, privateKey) };
  } finally {
    wipe(pkcs8);
    wipe(code);
  }
}

/** @param {string} passphrase @param {string[]} context @param {Uint8Array} pkcs8 @returns {Promise<PassphraseWrapper>} */
async function wrapWithPassphrase(passphrase, context, pkcs8) {
  const kdfSalt = randomBytes(KDF_SALT_BYTES);
  const key = await passphraseKey(passphrase, kdfSalt, PASSPHRASE_ITERATIONS);
  const box = await sealBox(key, PASSPHRASE_PURPOSE, context, pkcs8);
  return { kdf: KDF, iterations: PASSPHRASE_ITERATIONS, kdfSalt: toBase64Url(kdfSalt), ...box };
}

/** @param {Uint8Array} code @param {string[]} context @param {Uint8Array} pkcs8 @returns {Promise<Box>} */
async function wrapWithRecovery(code, context, pkcs8) {
  return sealBox(await secretKey(code), RECOVERY_PURPOSE, context, pkcs8);
}

/**
 * Reads a stored record's shape. Nothing in it is trusted yet: the member
 * id and public key are proven only when a wrapper opens, because both are
 * bound into each wrapper.
 * @param {unknown} value
 * @returns {IdentityRecord}
 */
function readRecord(value) {
  const sent = envelope(value, "identity");
  const memberId = id(sent["memberId"], "The record's member id", "malformed");
  const publicKey = readPublicKey(sent["publicKey"], "The record's public key", "malformed");
  const wrapper = sent["passphrase"];
  if (typeof wrapper !== "object" || wrapper === null) return refuse("malformed", "The record has no passphrase wrapper.");
  const p = /** @type {Record<string, unknown>} */ (wrapper);
  if (p["kdf"] !== KDF) return refuse("unsupported", "The record's passphrase wrapper uses a key derivation this library does not read.");
  const iterations = p["iterations"];
  if (typeof iterations !== "number" || !Number.isSafeInteger(iterations) || iterations < PASSPHRASE_ITERATIONS || iterations > MAX_PASSPHRASE_ITERATIONS) {
    return refuse("unsupported", `The record's passphrase wrapper must use ${PASSPHRASE_ITERATIONS} to ${MAX_PASSPHRASE_ITERATIONS} rounds.`);
  }
  fromBase64Url(p["kdfSalt"], { what: "The passphrase salt", length: KDF_SALT_BYTES });
  readBox(p, MAX_PRIVATE_KEY_BYTES);
  readBox(sent["recovery"], MAX_PRIVATE_KEY_BYTES);
  const recovery = /** @type {Box} */ (sent["recovery"]);
  return {
    v: FORMAT,
    type: "identity",
    memberId,
    publicKey,
    passphrase: { kdf: KDF, iterations, kdfSalt: /** @type {string} */ (p["kdfSalt"]), salt: /** @type {string} */ (p["salt"]), nonce: /** @type {string} */ (p["nonce"]), ct: /** @type {string} */ (p["ct"]) },
    recovery: { salt: recovery.salt, nonce: recovery.nonce, ct: recovery.ct },
  };
}

/**
 * The private key's bytes, by passphrase or recovery code. The caller wipes them.
 * @param {IdentityRecord} record
 * @param {Credential} credential
 * @returns {Promise<Uint8Array>}
 */
async function unwrap(record, credential) {
  const context = [record.memberId, record.publicKey];
  /** @type {Uint8Array | null} */
  let pkcs8 = null;
  if (credential && typeof credential === "object" && "recoveryCode" in credential) {
    const code = recoveryBytes(credential.recoveryCode);
    if (code) {
      try {
        pkcs8 = await openBox(await secretKey(code), RECOVERY_PURPOSE, context, record.recovery, MAX_PRIVATE_KEY_BYTES);
      } finally {
        wipe(code);
      }
    }
  } else if (credential && typeof credential === "object" && "passphrase" in credential && typeof credential.passphrase === "string") {
    const typed = credential.passphrase.normalize("NFKC");
    // A passphrase too long to have been set is refused before the slow stretch.
    if ([...typed].length <= MAX_PASSPHRASE_LENGTH) {
      const key = await passphraseKey(typed, fromBase64Url(record.passphrase.kdfSalt, { what: "The passphrase salt", length: KDF_SALT_BYTES }), record.passphrase.iterations);
      pkcs8 = await openBox(key, PASSPHRASE_PURPOSE, context, record.passphrase, MAX_PRIVATE_KEY_BYTES);
    }
  } else {
    return refuse("invalid-argument", "Give a passphrase or a recovery code.");
  }
  return pkcs8 ?? refuse("unlock-failed", "That didn't unlock this identity.");
}

/**
 * Unlocks a stored identity with its passphrase or its recovery code.
 * @param {IdentityRecord} record
 * @param {Credential} credential
 * @returns {Promise<Identity>}
 */
export async function unlockIdentity(record, credential) {
  const read = readRecord(record);
  const pkcs8 = await unwrap(read, credential);
  try {
    const privateKey = await subtle.importKey("pkcs8", pkcs8, CURVE, false, ["deriveBits"]);
    return new Identity(read.memberId, read.publicKey, privateKey);
  } catch {
    return refuse("unlock-failed", "That didn't unlock this identity.");
  } finally {
    wipe(pkcs8);
  }
}

/**
 * Sets a new passphrase. Needs the current passphrase or the recovery
 * code. The recovery code keeps working. Answers the record to store in
 * place of the old one.
 * @param {IdentityRecord} record
 * @param {Credential} credential
 * @param {string} newPassphrase
 * @returns {Promise<IdentityRecord>}
 */
export async function changePassphrase(record, credential, newPassphrase) {
  const read = readRecord(record);
  const passphrase = cleanPassphrase(newPassphrase);
  const pkcs8 = await unwrap(read, credential);
  try {
    return { ...read, passphrase: await wrapWithPassphrase(passphrase, [read.memberId, read.publicKey], pkcs8) };
  } finally {
    wipe(pkcs8);
  }
}

/**
 * Makes a new recovery code; the old one stops working once the new record
 * is stored in place of the old. Needs the passphrase or the current code.
 * There is always a recovery code: it is replaced, never removed.
 * @param {IdentityRecord} record
 * @param {Credential} credential
 * @returns {Promise<{ record: IdentityRecord, recoveryCode: string }>}
 */
export async function replaceRecoveryCode(record, credential) {
  const read = readRecord(record);
  const pkcs8 = await unwrap(read, credential);
  const code = randomBytes(RECOVERY_BYTES);
  try {
    const recovery = await wrapWithRecovery(code, [read.memberId, read.publicKey], pkcs8);
    return { record: { ...read, recovery }, recoveryCode: grouped(toBase32(code), 4) };
  } finally {
    wipe(pkcs8);
    wipe(code);
  }
}

/**
 * A short code two people compare, in person or by voice, before one
 * trusts the other's public key. It covers the member id and the key, so
 * a server can't pass off its own key as theirs. 100 bits, as 20
 * characters in four groups.
 * @param {Member} member
 * @returns {Promise<string>}
 */
export async function fingerprint(member) {
  const who = readMember(member, "The member");
  const digest = new Uint8Array(await subtle.digest("SHA-256", encodeContext([FINGERPRINT_PURPOSE, who.memberId, who.publicKey])));
  return grouped(toBase32(digest, FINGERPRINT_BITS), 5);
}

// Kept for tools that need to show what a record claims before unlocking.
export { readRecord as readIdentityRecord };
