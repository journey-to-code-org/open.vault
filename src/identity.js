// A person's identity: one P-256 key pair made on their device. The public
// half is what others wrap the vault key to. The private half is stored
// only sealed: under a key from a recovery code, always, and under a key
// stretched from a passphrase, or a key from a passkey, or both. Any one
// of them opens it.
//
// The record this module makes is safe to hand to a server. The passphrase,
// the passkey's secret, the recovery code and the private key never leave
// the device.
import { fromBase32, fromBase64Url, grouped, randomBytes, toBase32, toBase64Url, utf8, wipe, encodeContext } from "./bytes.js";
import { envelope, FORMAT, id, member as readMember, publicKey as readPublicKey } from "./check.js";
import { refuse } from "./errors.js";
import { openBox, readBox, sealBox, secretKey } from "./seal.js";
import { WORDS } from "./words.js";

const subtle = globalThis.crypto.subtle;
const CURVE = { name: "ECDH", namedCurve: "P-256" };
const PASSPHRASE_PURPOSE = "open.vault/identity/passphrase/v1";
const RECOVERY_PURPOSE = "open.vault/identity/recovery/v1";
const PASSKEY_PURPOSE = "open.vault/identity/passkey/v1";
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
const PASSKEY_SECRET_BYTES = 32;
const MAX_CREDENTIAL_ID_BYTES = 1023; // the longest a WebAuthn credential id may be
const MAX_PASSKEYS = 16;
const MAX_PRIVATE_KEY_BYTES = 512;
const FINGERPRINT_BITS = 100;

/**
 * @typedef {import("./check.js").Member} Member
 * @typedef {import("./seal.js").Box} Box
 * @typedef {{ kdf: "pbkdf2-sha256", iterations: number, kdfSalt: string } & Box} PassphraseWrapper
 * @typedef {{ credentialId: string } & Box} PasskeyWrapper
 * @typedef {{ v: 1, type: "identity", memberId: string, publicKey: string, passphrase?: PassphraseWrapper, passkeys?: PasskeyWrapper[], recovery: Box }} IdentityRecord
 * @typedef {{ credentialId: string, secret: Uint8Array | ArrayBuffer }} Passkey
 * @typedef {{ passphrase: string } | { recoveryCode: string } | { passkey: Passkey }} Credential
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
 * What to hand WebAuthn as `extensions.prf.eval.first`, when registering a
 * passkey and each time it is used to sign in. The 32 bytes that come back
 * as `prf.results.first` are the passkey's `secret` here. Always the same
 * bytes: the authenticator ties its answer to the one credential, and the
 * box ties it to the one identity.
 * @returns {Uint8Array}
 */
export function passkeyPrfInput() {
  return utf8(PASSKEY_PURPOSE);
}

/**
 * A passkey as the caller gave it, with the library's own copy of the
 * secret. The caller of this wipes that copy.
 * @param {unknown} value
 * @returns {{ credentialId: string, secret: Uint8Array }}
 */
function readPasskey(value) {
  if (typeof value !== "object" || value === null) return refuse("invalid-argument", "Give the passkey's credential id and its secret.");
  const sent = /** @type {Record<string, unknown>} */ (value);
  const credentialId = credentialIdOf(sent["credentialId"], "invalid-argument");
  const secret = sent["secret"];
  const bytes = secret instanceof Uint8Array ? new Uint8Array(secret) : secret instanceof ArrayBuffer ? new Uint8Array(secret.slice(0)) : null;
  if (!bytes || bytes.length !== PASSKEY_SECRET_BYTES) {
    wipe(bytes);
    return refuse("invalid-argument", `A passkey's secret is the ${PASSKEY_SECRET_BYTES} bytes its authenticator answered with.`);
  }
  return { credentialId, secret: bytes };
}

/** @param {unknown} value @param {"invalid-argument" | "malformed"} code */
function credentialIdOf(value, code) {
  try {
    if (fromBase64Url(value, { what: "The credential id", max: MAX_CREDENTIAL_ID_BYTES }).length > 0) return /** @type {string} */ (value);
  } catch {
    // one answer for every way it can be wrong
  }
  return refuse(code, "A passkey's credential id is its WebAuthn id, in base64url.");
}

/** @param {Uint8Array} secret @param {string} credentialId @param {string[]} context @param {Uint8Array} pkcs8 @returns {Promise<PasskeyWrapper>} */
async function wrapWithPasskey(secret, credentialId, context, pkcs8) {
  return { credentialId, ...(await sealBox(await secretKey(secret), PASSKEY_PURPOSE, [...context, credentialId], pkcs8)) };
}

/**
 * A record with its boxes in a fixed order, and no empty parts.
 * @param {IdentityRecord} from
 * @param {{ passphrase?: PassphraseWrapper | undefined, passkeys?: PasskeyWrapper[] | undefined, recovery?: Box }} parts what to replace
 * @returns {IdentityRecord}
 */
function recordWith(from, parts) {
  const passphrase = "passphrase" in parts ? parts.passphrase : from.passphrase;
  const passkeys = "passkeys" in parts ? parts.passkeys : from.passkeys;
  return {
    v: FORMAT,
    type: "identity",
    memberId: from.memberId,
    publicKey: from.publicKey,
    ...(passphrase ? { passphrase } : {}),
    ...(passkeys && passkeys.length > 0 ? { passkeys } : {}),
    recovery: parts.recovery ?? from.recovery,
  };
}

/**
 * Makes a new identity. Answers the record to store, the recovery code to
 * show the person once, and the identity, unlocked.
 *
 * Give a passphrase, a passkey, or both. An identity made with a passkey
 * and no passphrase has nothing in its record that can be guessed.
 * @param {{ memberId: string, passphrase?: string, passkey?: Passkey }} input
 * @returns {Promise<{ record: IdentityRecord, recoveryCode: string, identity: Identity }>}
 */
export async function createIdentity(input) {
  const memberId = id(input?.memberId, "The member id");
  if (input.passphrase === undefined && input.passkey === undefined) return refuse("invalid-argument", "Give a passphrase, a passkey, or both.");
  const passphrase = input.passphrase === undefined ? null : cleanPassphrase(input.passphrase);
  const passkey = input.passkey === undefined ? null : readPasskey(input.passkey);
  const pair = await subtle.generateKey(CURVE, true, ["deriveBits"]);
  const publicKey = toBase64Url(new Uint8Array(await subtle.exportKey("raw", pair.publicKey)));
  const pkcs8 = new Uint8Array(await subtle.exportKey("pkcs8", pair.privateKey));
  const code = randomBytes(RECOVERY_BYTES);
  try {
    const context = [memberId, publicKey];
    const recovery = await wrapWithRecovery(code, context, pkcs8);
    const record = recordWith(
      { v: FORMAT, type: "identity", memberId, publicKey, recovery },
      {
        passphrase: passphrase === null ? undefined : await wrapWithPassphrase(passphrase, context, pkcs8),
        passkeys: passkey === null ? undefined : [await wrapWithPasskey(passkey.secret, passkey.credentialId, context, pkcs8)],
      },
    );
    const privateKey = await subtle.importKey("pkcs8", pkcs8, CURVE, false, ["deriveBits"]);
    return { record, recoveryCode: grouped(toBase32(code), 4), identity: new Identity(memberId, publicKey, privateKey) };
  } finally {
    wipe(pkcs8);
    wipe(code);
    wipe(passkey?.secret);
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
  readBox(sent["recovery"], MAX_PRIVATE_KEY_BYTES);
  return recordWith(
    { v: FORMAT, type: "identity", memberId, publicKey, recovery: boxOf(sent["recovery"]) },
    { passphrase: sent["passphrase"] === undefined ? undefined : readPassphraseWrapper(sent["passphrase"]), passkeys: sent["passkeys"] === undefined ? undefined : readPasskeyWrappers(sent["passkeys"]) },
  );
}

/** Just the three fields of a box already checked by `readBox`. @param {unknown} value @returns {Box} */
function boxOf(value) {
  const box = /** @type {Box} */ (value);
  return { salt: box.salt, nonce: box.nonce, ct: box.ct };
}

/** @param {unknown} wrapper @returns {PassphraseWrapper} */
function readPassphraseWrapper(wrapper) {
  if (typeof wrapper !== "object" || wrapper === null) return refuse("malformed", "The record's passphrase wrapper is not one.");
  const p = /** @type {Record<string, unknown>} */ (wrapper);
  if (p["kdf"] !== KDF) return refuse("unsupported", "The record's passphrase wrapper uses a key derivation this library does not read.");
  const iterations = p["iterations"];
  if (typeof iterations !== "number" || !Number.isSafeInteger(iterations) || iterations < PASSPHRASE_ITERATIONS || iterations > MAX_PASSPHRASE_ITERATIONS) {
    return refuse("unsupported", `The record's passphrase wrapper must use ${PASSPHRASE_ITERATIONS} to ${MAX_PASSPHRASE_ITERATIONS} rounds.`);
  }
  fromBase64Url(p["kdfSalt"], { what: "The passphrase salt", length: KDF_SALT_BYTES });
  readBox(p, MAX_PRIVATE_KEY_BYTES);
  return { kdf: KDF, iterations, kdfSalt: /** @type {string} */ (p["kdfSalt"]), ...boxOf(p) };
}

/** @param {unknown} list @returns {PasskeyWrapper[]} */
function readPasskeyWrappers(list) {
  if (!Array.isArray(list) || list.length < 1 || list.length > MAX_PASSKEYS) return refuse("malformed", `The record's passkeys must be a list of 1 to ${MAX_PASSKEYS}.`);
  /** @type {PasskeyWrapper[]} */
  const wrappers = [];
  for (const one of list) {
    if (typeof one !== "object" || one === null) return refuse("malformed", "A passkey wrapper in the record is not one.");
    const credentialId = credentialIdOf(/** @type {Record<string, unknown>} */ (one)["credentialId"], "malformed");
    if (wrappers.some((seen) => seen.credentialId === credentialId)) return refuse("malformed", "The record lists a passkey twice.");
    readBox(one, MAX_PRIVATE_KEY_BYTES);
    wrappers.push({ credentialId, ...boxOf(one) });
  }
  return wrappers;
}

/**
 * The private key's bytes, by passphrase, passkey or recovery code. The caller wipes them.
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
    if (record.passphrase && [...typed].length <= MAX_PASSPHRASE_LENGTH) {
      const key = await passphraseKey(typed, fromBase64Url(record.passphrase.kdfSalt, { what: "The passphrase salt", length: KDF_SALT_BYTES }), record.passphrase.iterations);
      pkcs8 = await openBox(key, PASSPHRASE_PURPOSE, context, record.passphrase, MAX_PRIVATE_KEY_BYTES);
    }
  } else if (credential && typeof credential === "object" && "passkey" in credential) {
    const passkey = readPasskey(credential.passkey);
    try {
      const wrapper = record.passkeys?.find((one) => one.credentialId === passkey.credentialId);
      if (wrapper) pkcs8 = await openBox(await secretKey(passkey.secret), PASSKEY_PURPOSE, [...context, passkey.credentialId], wrapper, MAX_PRIVATE_KEY_BYTES);
    } finally {
      wipe(passkey.secret);
    }
  } else {
    return refuse("invalid-argument", "Give a passphrase, a passkey or a recovery code.");
  }
  return pkcs8 ?? refuse("unlock-failed", "That didn't unlock this identity.");
}

/**
 * Unlocks a stored identity with its passphrase, one of its passkeys, or
 * its recovery code.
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
 * Sets a new passphrase, or a first one. Needs the current passphrase, a
 * passkey or the recovery code. The others keep working. Answers the
 * record to store in place of the old one.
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
    return recordWith(read, { passphrase: await wrapWithPassphrase(passphrase, [read.memberId, read.publicKey], pkcs8) });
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
    return { record: recordWith(read, { recovery }), recoveryCode: grouped(toBase32(code), 4) };
  } finally {
    wipe(pkcs8);
    wipe(code);
  }
}

/**
 * Lets a passkey unlock this identity as well. Needs something that
 * already unlocks it. Answers the record to store in place of the old one.
 * An identity holds up to 16 passkeys, one box each.
 * @param {IdentityRecord} record
 * @param {Credential} credential
 * @param {Passkey} passkey the new one
 * @returns {Promise<IdentityRecord>}
 */
export async function addPasskey(record, credential, passkey) {
  const read = readRecord(record);
  const added = readPasskey(passkey);
  /** @type {Uint8Array | null} */
  let pkcs8 = null;
  try {
    const others = (read.passkeys ?? []).filter((one) => one.credentialId !== added.credentialId);
    if (others.length >= MAX_PASSKEYS) return refuse("invalid-argument", `An identity holds at most ${MAX_PASSKEYS} passkeys.`);
    pkcs8 = await unwrap(read, credential);
    return recordWith(read, { passkeys: [...others, await wrapWithPasskey(added.secret, added.credentialId, [read.memberId, read.publicKey], pkcs8)] });
  } finally {
    wipe(pkcs8);
    wipe(added.secret);
  }
}

/**
 * Takes a passkey's box out of the record, for a passkey that was lost or
 * deleted. Needs no credential: it only takes away a way in. The last way
 * in other than the recovery code can't be removed.
 * @param {IdentityRecord} record
 * @param {string} credentialId
 * @returns {IdentityRecord}
 */
export function removePasskey(record, credentialId) {
  const read = readRecord(record);
  const wanted = credentialIdOf(credentialId, "invalid-argument");
  const others = (read.passkeys ?? []).filter((one) => one.credentialId !== wanted);
  if (others.length === (read.passkeys ?? []).length) return refuse("invalid-argument", "This identity has no passkey with that credential id.");
  if (others.length === 0 && !read.passphrase) return refuse("invalid-argument", "That is this identity's only way in besides the recovery code. Add a passphrase or another passkey first.");
  return recordWith(read, { passkeys: others });
}

/**
 * Takes the passphrase's box out of the record, once a passkey unlocks the
 * identity. From then on a copy of the record holds nothing that can be
 * guessed. A copy taken earlier still holds the old box, and the private
 * key it opens has not changed: this protects against copies made from now
 * on, not ones already made. For an identity that never had one, make it
 * with a passkey and no passphrase.
 * @param {IdentityRecord} record
 * @returns {IdentityRecord}
 */
export function removePassphrase(record) {
  const read = readRecord(record);
  if (!read.passphrase) return refuse("invalid-argument", "This identity has no passphrase.");
  if (!read.passkeys) return refuse("invalid-argument", "Add a passkey before removing the passphrase.");
  return recordWith(read, { passphrase: undefined });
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
