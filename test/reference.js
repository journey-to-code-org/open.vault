// A second, separate implementation of the envelope format, written with
// node:crypto instead of Web Crypto and sharing no code with src/. The
// tests seal with one and open with the other, both ways, so the format
// in docs/DESIGN.md is what the library really does.
//
// Unlike the library, this one handles raw key bytes freely. It is for
// tests and for making test vectors only.
import { createCipheriv, createDecipheriv, createECDH, createHash, createPrivateKey, createPublicKey, diffieHellman, hkdfSync, pbkdf2Sync, randomBytes } from "node:crypto";

/** @param {Buffer | Uint8Array} bytes */
const b64 = (bytes) => Buffer.from(bytes).toString("base64url");
/** @param {string} text */
const raw = (text) => Buffer.from(text, "base64url");
const BASE32 = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/** @param {readonly string[]} parts */
export function context(parts) {
  const chunks = [Buffer.alloc(4)];
  /** @type {Buffer} */ (chunks[0]).writeUInt32BE(parts.length);
  for (const part of parts) {
    const bytes = Buffer.from(part, "utf8");
    const length = Buffer.alloc(4);
    length.writeUInt32BE(bytes.length);
    chunks.push(length, bytes);
  }
  return Buffer.concat(chunks);
}

/** @param {Buffer} secret @param {string} purpose @param {readonly string[]} bound @param {Buffer} plaintext */
export function sealBox(secret, purpose, bound, plaintext) {
  const salt = randomBytes(32);
  const nonce = randomBytes(12);
  const key = Buffer.from(hkdfSync("sha256", secret, salt, Buffer.from(purpose, "utf8"), 32));
  const cipher = createCipheriv("aes-256-gcm", key, nonce);
  cipher.setAAD(context([purpose, ...bound]));
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
  return { salt: b64(salt), nonce: b64(nonce), ct: b64(ct) };
}

/** @param {Buffer} secret @param {string} purpose @param {readonly string[]} bound @param {{ salt: string, nonce: string, ct: string }} box */
export function openBox(secret, purpose, bound, box) {
  const key = Buffer.from(hkdfSync("sha256", secret, raw(box.salt), Buffer.from(purpose, "utf8"), 32));
  const ct = raw(box.ct);
  const decipher = createDecipheriv("aes-256-gcm", key, raw(box.nonce));
  decipher.setAAD(context([purpose, ...bound]));
  decipher.setAuthTag(ct.subarray(ct.length - 16));
  return Buffer.concat([decipher.update(ct.subarray(0, ct.length - 16)), decipher.final()]);
}

/** @param {string} code */
export function recoveryBytes(code) {
  let bits = "";
  for (const char of code.replace(/-/g, "")) bits += BASE32.indexOf(char).toString(2).padStart(5, "0");
  return Buffer.from(/** @type {string[]} */ (bits.slice(0, 256).match(/.{8}/g)).map((byte) => parseInt(byte, 2)));
}

/** @param {Buffer} bytes @param {number} bits */
function base32(bytes, bits) {
  let all = "";
  for (const byte of bytes) all += byte.toString(2).padStart(8, "0");
  all = all.slice(0, bits).padEnd(Math.ceil(bits / 5) * 5, "0");
  return /** @type {string[]} */ (all.match(/.{5}/g)).map((five) => BASE32[parseInt(five, 2)]).join("");
}

/** The private key (PKCS #8) from an identity record, by passphrase or recovery code. */
export function privateKeyOf(/** @type {any} */ record, /** @type {{ passphrase?: string, recoveryCode?: string, passkey?: { credentialId: string, secret: Uint8Array } }} */ by) {
  const bound = [record.memberId, record.publicKey];
  if (by.recoveryCode) return openBox(recoveryBytes(by.recoveryCode), "open.vault/identity/recovery/v1", bound, record.recovery);
  if (by.passkey) {
    const wrapper = record.passkeys.find((/** @type {any} */ one) => one.credentialId === by.passkey.credentialId);
    return openBox(Buffer.from(by.passkey.secret), "open.vault/identity/passkey/v1", [...bound, wrapper.credentialId], wrapper);
  }
  const stretched = pbkdf2Sync(Buffer.from(/** @type {string} */ (by.passphrase).normalize("NFKC"), "utf8"), raw(record.passphrase.kdfSalt), record.passphrase.iterations, 32, "sha256");
  return openBox(stretched, "open.vault/identity/passphrase/v1", bound, record.passphrase);
}

/** A new identity record and its secrets, made without the library. */
export function makeIdentity(/** @type {string} */ memberId, /** @type {string} */ passphrase) {
  const ecdh = createECDH("prime256v1");
  ecdh.generateKeys();
  const publicKey = b64(ecdh.getPublicKey());
  const pkcs8 = pkcs8Of(ecdh.getPrivateKey(), ecdh.getPublicKey());
  const bound = [memberId, publicKey];
  const kdfSalt = randomBytes(16);
  const stretched = pbkdf2Sync(Buffer.from(passphrase.normalize("NFKC"), "utf8"), kdfSalt, 600_000, 32, "sha256");
  const code = randomBytes(32);
  const record = {
    v: 1,
    type: "identity",
    memberId,
    publicKey,
    passphrase: { kdf: "pbkdf2-sha256", iterations: 600_000, kdfSalt: b64(kdfSalt), ...sealBox(stretched, "open.vault/identity/passphrase/v1", bound, pkcs8) },
    recovery: sealBox(code, "open.vault/identity/recovery/v1", bound, pkcs8),
  };
  return { record, pkcs8, recoveryCode: /** @type {string[]} */ (base32(code, 256).match(/.{4}/g)).join("-") };
}

/** @param {Buffer} d @param {Buffer} point */
function pkcs8Of(d, point) {
  const jwk = { kty: "EC", crv: "P-256", d: b64(d), x: b64(point.subarray(1, 33)), y: b64(point.subarray(33)) };
  return /** @type {Buffer} */ (createPrivateKey({ key: jwk, format: "jwk" }).export({ type: "pkcs8", format: "der" }));
}

/** @param {string} publicKey */
function publicOf(publicKey) {
  const point = raw(publicKey);
  return createPublicKey({ key: { kty: "EC", crv: "P-256", x: b64(point.subarray(1, 33)), y: b64(point.subarray(33)) }, format: "jwk" });
}

/** @param {Buffer} pkcs8 @param {string} publicKey */
const agree = (pkcs8, publicKey) => diffieHellman({ privateKey: createPrivateKey({ key: pkcs8, format: "der", type: "pkcs8" }), publicKey: publicOf(publicKey) });

const grantBound = (/** @type {any} */ g) => [g.vaultId, String(g.epoch), g.from.memberId, g.from.publicKey, g.to.memberId, g.to.publicKey, g.ephemeralKey];

/** The vault key from a grant, given the recipient's private key. */
export function vaultKeyOf(/** @type {any} */ grant, /** @type {Buffer} */ recipientPkcs8) {
  const secret = Buffer.concat([agree(recipientPkcs8, grant.ephemeralKey), agree(recipientPkcs8, grant.from.publicKey)]);
  return openBox(secret, "open.vault/grant/v1", grantBound(grant), grant);
}

/** A grant, made without the library. */
export function makeGrant(/** @type {Buffer} */ vaultKey, /** @type {string} */ vaultId, /** @type {number} */ epoch, /** @type {{ memberId: string, publicKey: string }} */ from, /** @type {Buffer} */ fromPkcs8, /** @type {{ memberId: string, publicKey: string }} */ to) {
  const oneTime = createECDH("prime256v1");
  oneTime.generateKeys();
  const head = { v: 1, type: "grant", vaultId, epoch, from, to, ephemeralKey: b64(oneTime.getPublicKey()) };
  const secret = Buffer.concat([oneTime.computeSecret(raw(to.publicKey)), agree(fromPkcs8, to.publicKey)]);
  return { ...head, ...sealBox(secret, "open.vault/grant/v1", grantBound(head), vaultKey) };
}

const itemBound = (/** @type {any} */ i) => [i.vaultId, String(i.epoch), i.id, String(i.version)];

/** An item's value, given the vault key. */
export function valueOf(/** @type {any} */ item, /** @type {Buffer} */ vaultKey) {
  const padded = openBox(vaultKey, "open.vault/item/v1", itemBound(item), item);
  return JSON.parse(padded.subarray(4, 4 + padded.readUInt32BE(0)).toString("utf8"));
}

/** A sealed item, made without the library. */
export function makeItem(/** @type {Buffer} */ vaultKey, /** @type {string} */ vaultId, /** @type {number} */ epoch, /** @type {string} */ id, /** @type {number} */ version, /** @type {unknown} */ value) {
  const text = Buffer.from(JSON.stringify(value), "utf8");
  const padded = Buffer.alloc(Math.ceil((4 + text.length) / 64) * 64);
  padded.writeUInt32BE(text.length);
  text.copy(padded, 4);
  const head = { v: 1, type: "item", vaultId, epoch, id, version };
  return { ...head, ...sealBox(vaultKey, "open.vault/item/v1", itemBound(head), padded) };
}

/** A sealed file: its envelope, and its body as base64url so it fits in JSON. */
export function makeFile(/** @type {Buffer} */ vaultKey, /** @type {string} */ vaultId, /** @type {number} */ epoch, /** @type {string} */ id, /** @type {number} */ version, /** @type {Buffer} */ bytes) {
  const padded = Buffer.alloc(Math.ceil((4 + bytes.length) / 64) * 64);
  padded.writeUInt32BE(bytes.length);
  bytes.copy(padded, 4);
  const head = { v: 1, type: "file", vaultId, epoch, id, version };
  const { salt, nonce, ct } = sealBox(vaultKey, "open.vault/file/v1", itemBound(head), padded);
  return { sealed: { ...head, salt, nonce, size: raw(ct).length }, body: ct };
}

/** A sealed file's bytes, given the vault key, its envelope and its body. */
export function fileBytesOf(/** @type {any} */ sealed, /** @type {Uint8Array} */ body, /** @type {Buffer} */ vaultKey) {
  const padded = openBox(vaultKey, "open.vault/file/v1", itemBound(sealed), { salt: sealed.salt, nonce: sealed.nonce, ct: b64(Buffer.from(body)) });
  return padded.subarray(4, 4 + padded.readUInt32BE(0));
}

/** @param {{ memberId: string, publicKey: string }} member */
export function fingerprint(member) {
  const digest = createHash("sha256").update(context(["open.vault/fingerprint/v1", member.memberId, member.publicKey])).digest();
  return /** @type {string[]} */ (base32(digest, 100).match(/.{5}/g)).join("-");
}

const manifestBound = (/** @type {any} */ m) => [m.vaultId, String(m.epoch), String(m.serial)];

/** A manifest's listing, id to version, given the vault key. */
export function listingOf(/** @type {any} */ manifest, /** @type {Buffer} */ vaultKey) {
  const padded = openBox(vaultKey, "open.vault/manifest/v1", manifestBound(manifest), manifest);
  return JSON.parse(padded.subarray(4, 4 + padded.readUInt32BE(0)).toString("utf8")).items;
}

/** A sealed manifest, made without the library. */
export function makeManifest(/** @type {Buffer} */ vaultKey, /** @type {string} */ vaultId, /** @type {number} */ epoch, /** @type {number} */ serial, /** @type {Record<string, number>} */ items) {
  const text = Buffer.from(JSON.stringify({ items }), "utf8");
  const padded = Buffer.alloc(Math.ceil((4 + text.length) / 64) * 64);
  padded.writeUInt32BE(text.length);
  text.copy(padded, 4);
  const head = { v: 1, type: "manifest", vaultId, epoch, serial };
  return { ...head, ...sealBox(vaultKey, "open.vault/manifest/v1", manifestBound(head), padded) };
}

/** The digest that names one sealed manifest. */
export function manifestDigest(/** @type {any} */ m) {
  return b64(createHash("sha256").update(context(["open.vault/checkpoint/v1", m.vaultId, String(m.epoch), String(m.serial), m.salt, m.nonce, m.ct])).digest());
}

/** The checkpoint a device stores after opening a sealed manifest, and its code. */
export function checkpointOf(/** @type {any} */ m) {
  const checkpoint = { v: 1, type: "checkpoint", vaultId: m.vaultId, epoch: m.epoch, serial: m.serial, digest: manifestDigest(m) };
  const digest = createHash("sha256").update(context(["open.vault/checkpoint-code/v1", m.vaultId, String(m.epoch), String(m.serial), checkpoint.digest])).digest();
  return { checkpoint, code: /** @type {string[]} */ (base32(digest, 100).match(/.{5}/g)).join("-") };
}

/** A new identity that unlocks by passkey and recovery code only, made without the library. */
export function makePasskeyIdentity(/** @type {string} */ memberId, /** @type {string} */ credentialId, /** @type {Buffer} */ secret) {
  const ecdh = createECDH("prime256v1");
  ecdh.generateKeys();
  const publicKey = b64(ecdh.getPublicKey());
  const pkcs8 = pkcs8Of(ecdh.getPrivateKey(), ecdh.getPublicKey());
  const bound = [memberId, publicKey];
  const code = randomBytes(32);
  const record = {
    v: 1,
    type: "identity",
    memberId,
    publicKey,
    passkeys: [{ credentialId, ...sealBox(secret, "open.vault/identity/passkey/v1", [...bound, credentialId], pkcs8) }],
    recovery: sealBox(code, "open.vault/identity/recovery/v1", bound, pkcs8),
  };
  return { record, pkcs8, recoveryCode: /** @type {string[]} */ (base32(code, 256).match(/.{4}/g)).join("-") };
}
