// A vault: one random 256-bit key shared by its members. The key reaches a
// member only as a grant, sealed so that only that member can open it and
// so that it provably came from a member they trust. Everything stored in
// the vault is sealed under the vault key, bound to its own id and version.
//
// A server holding every grant and every item can read none of them, and
// cannot make a new one that a member's device will accept.
import { concat, fromBase64Url, fromUtf8, randomBytes, toBase64Url, uint32, utf8, wipe } from "./bytes.js";
import { count, envelope, FORMAT, id, MAX_EPOCH, member as readMember, PUBLIC_KEY_BYTES, sameMember } from "./check.js";
import { refuse } from "./errors.js";
import { Identity, privateKeyOf } from "./identity.js";
import { changedListing, decodeListing, encodeListing, isBehind, listingOf, Manifest, manifestDigest, nextSerial, readCheckpoint } from "./manifest.js";
import { NONCE_BYTES, openBox, openRaw, SALT_BYTES, sealBox, sealRaw, secretKey, TAG_BYTES } from "./seal.js";

const subtle = globalThis.crypto.subtle;
const CURVE = { name: "ECDH", namedCurve: "P-256" };
const GRANT_PURPOSE = "open.vault/grant/v1";
const ITEM_PURPOSE = "open.vault/item/v1";
const MANIFEST_PURPOSE = "open.vault/manifest/v1";
const FILE_PURPOSE = "open.vault/file/v1";
const VAULT_KEY_BYTES = 32;
/** The largest value an item may hold, as JSON text in UTF-8. */
export const MAX_ITEM_BYTES = 256 * 1024;
const PAD_TO = 64;
/** The largest file `sealFile` takes, in bytes. */
export const MAX_FILE_BYTES = 64 * 1024 * 1024;

/**
 * @typedef {import("./check.js").Member} Member
 * @typedef {import("./seal.js").Box} Box
 * @typedef {{ v: 1, type: "grant", vaultId: string, epoch: number, from: Member, to: Member, ephemeralKey: string } & Box} Grant
 * @typedef {{ v: 1, type: "item", vaultId: string, epoch: number, id: string, version: number } & Box} SealedItem
 * @typedef {{ v: 1, type: "manifest", vaultId: string, epoch: number, serial: number } & Box} SealedManifest
 * @typedef {{ v: 1, type: "file", vaultId: string, epoch: number, id: string, version: number, salt: string, nonce: string, size: number }} SealedFile
 * @typedef {import("./manifest.js").Checkpoint} Checkpoint
 * @typedef {{ key: CryptoKey, grant: Grant, identity: Identity }} VaultState
 */

/** @type {WeakMap<Vault, VaultState>} */
const states = new WeakMap();

/** An open vault. Its key can be used but not read out. */
export class Vault {
  /** @param {string} vaultId @param {number} epoch @param {VaultState} state */
  constructor(vaultId, epoch, state) {
    /** @readonly */ this.vaultId = vaultId;
    /** The vault key's generation. It goes up by one each time the key is replaced. @readonly */
    this.epoch = epoch;
    states.set(this, state);
    Object.freeze(this);
  }
  get locked() {
    return !states.has(this);
  }
  /** Drops the vault key. */
  lock() {
    states.delete(this);
  }
}

/** @param {Vault} vault */
function stateOf(vault) {
  if (!(vault instanceof Vault)) return refuse("invalid-argument", "An open vault is needed.");
  return states.get(vault) ?? refuse("locked", "This vault is locked.");
}

/** @param {string} key base64url, already checked */
function importPublic(key) {
  return subtle.importKey("raw", fromBase64Url(key, { what: "The public key", length: PUBLIC_KEY_BYTES }), CURVE, false, []).catch(() => refuse("malformed", "That public key is not a point on the curve."));
}

/** @param {CryptoKey} privateKey @param {CryptoKey} publicKey */
async function agree(privateKey, publicKey) {
  return new Uint8Array(await subtle.deriveBits({ name: "ECDH", public: publicKey }, privateKey, 256));
}

/** What a grant binds, in order. Changing any of it makes the grant unopenable. */
const grantContext = (/** @type {string} */ vaultId, /** @type {number} */ epoch, /** @type {Member} */ from, /** @type {Member} */ to, /** @type {string} */ ephemeralKey) => [vaultId, String(epoch), from.memberId, from.publicKey, to.memberId, to.publicKey, ephemeralKey];

/**
 * The key a grant is sealed under, from two agreements: a one-time key
 * with the recipient's key, and the sender's own key with the recipient's
 * key. The first means a grant can't be opened by someone who later
 * learns only the sender's key. The second means only the named sender
 * could have made it.
 * @param {Uint8Array} oneTime @param {Uint8Array} between
 */
async function grantSecret(oneTime, between) {
  const both = concat(oneTime, between);
  try {
    return await secretKey(both);
  } finally {
    wipe(both);
    wipe(oneTime);
    wipe(between);
  }
}

/**
 * @param {Uint8Array} vaultKey
 * @param {string} vaultId @param {number} epoch
 * @param {Identity} from @param {Member} to
 * @returns {Promise<Grant>}
 */
async function makeGrant(vaultKey, vaultId, epoch, from, to) {
  const theirs = await importPublic(to.publicKey);
  const oneTimePair = await subtle.generateKey(CURVE, false, ["deriveBits"]);
  const ephemeralKey = toBase64Url(new Uint8Array(await subtle.exportKey("raw", oneTimePair.publicKey)));
  const secret = await grantSecret(await agree(oneTimePair.privateKey, theirs), await agree(privateKeyOf(from), theirs));
  const box = await sealBox(secret, GRANT_PURPOSE, grantContext(vaultId, epoch, from.member, to, ephemeralKey), vaultKey);
  return { v: FORMAT, type: "grant", vaultId, epoch, from: from.member, to, ephemeralKey, ...box };
}

/** @param {unknown} value @returns {Grant} */
function readGrant(value) {
  const sent = envelope(value, "grant");
  const ephemeralKey = sent["ephemeralKey"];
  fromBase64Url(ephemeralKey, { what: "The grant's one-time key", length: PUBLIC_KEY_BYTES });
  return {
    v: FORMAT,
    type: "grant",
    vaultId: id(sent["vaultId"], "The grant's vault id", "malformed"),
    epoch: count(sent["epoch"], "The grant's epoch", "malformed"),
    from: readMember(sent["from"], "The grant's sender", "malformed"),
    to: readMember(sent["to"], "The grant's recipient", "malformed"),
    ephemeralKey: /** @type {string} */ (ephemeralKey),
    salt: /** @type {string} */ (sent["salt"]),
    nonce: /** @type {string} */ (sent["nonce"]),
    ct: /** @type {string} */ (sent["ct"]),
  };
}

/**
 * The vault key's bytes from a grant already checked to be for `identity`
 * from a trusted sender. The caller wipes them.
 * @param {Grant} grant @param {Identity} identity
 */
async function vaultKeyFrom(grant, identity) {
  const mine = privateKeyOf(identity);
  const secret = await grantSecret(await agree(mine, await importPublic(grant.ephemeralKey)), await agree(mine, await importPublic(grant.from.publicKey)));
  const vaultKey = await openBox(secret, GRANT_PURPOSE, grantContext(grant.vaultId, grant.epoch, grant.from, grant.to, grant.ephemeralKey), grant, VAULT_KEY_BYTES);
  if (!vaultKey || vaultKey.length !== VAULT_KEY_BYTES) {
    wipe(vaultKey);
    return refuse("open-failed", "That grant could not be opened.");
  }
  return vaultKey;
}

/**
 * Makes a new vault with one member, its creator. Answers the open vault
 * and the creator's own grant, to store.
 * @param {{ vaultId: string, identity: Identity }} input
 * @returns {Promise<{ vault: Vault, grant: Grant }>}
 */
export async function createVault(input) {
  const vaultId = id(input?.vaultId, "The vault id");
  privateKeyOf(input?.identity);
  return freshVault(vaultId, 1, input.identity, []);
}

/**
 * @param {string} vaultId @param {number} epoch @param {Identity} identity @param {Member[]} others
 * @returns {Promise<{ vault: Vault, grant: Grant, grants: Grant[] }>}
 */
async function freshVault(vaultId, epoch, identity, others) {
  const vaultKey = randomBytes(VAULT_KEY_BYTES);
  try {
    const grant = await makeGrant(vaultKey, vaultId, epoch, identity, identity.member);
    const grants = [grant];
    for (const other of others) grants.push(await makeGrant(vaultKey, vaultId, epoch, identity, other));
    return { vault: new Vault(vaultId, epoch, { key: await secretKey(vaultKey), grant, identity }), grant, grants };
  } finally {
    wipe(vaultKey);
  }
}

/**
 * Opens a vault from the grant addressed to this identity.
 *
 * `trusted` lists the members whose keys this person has checked by
 * fingerprint. A grant from anyone else is refused, however well formed:
 * a server can make a grant to any public key, so only the sender's key
 * says where a vault key came from. A grant this identity made for itself
 * is always trusted.
 *
 * `checkpoint` is what this device stored from the last manifest it opened
 * (see `openManifest`). A server that hands back a grant for a vault key
 * that has since been replaced is then refused. Without a checkpoint,
 * `vaultId` names the vault the caller means to open and `atLeastEpoch`
 * the newest epoch this device has seen, to the same end.
 * @param {{ grant: Grant, identity: Identity, trusted?: readonly Member[], vaultId?: string, atLeastEpoch?: number, checkpoint?: Checkpoint | null }} input
 * @returns {Promise<Vault>}
 */
export async function openVault(input) {
  const grant = readGrant(input?.grant);
  const identity = input?.identity;
  privateKeyOf(identity);
  const trusted = (input.trusted ?? []).map((one) => readMember(one, "A trusted member"));
  if (!sameMember(grant.to, identity.member)) return refuse("not-for-you", "That grant is addressed to someone else.");
  if (!sameMember(grant.from, identity.member) && !trusted.some((one) => sameMember(one, grant.from))) {
    return refuse("untrusted-sender", "That grant is from a member whose key hasn't been checked.");
  }
  if (input.vaultId !== undefined && grant.vaultId !== id(input.vaultId, "The vault id")) return refuse("wrong-vault", "That grant is for a different vault.");
  if (input.atLeastEpoch !== undefined && grant.epoch < count(input.atLeastEpoch, "The newest epoch seen")) return refuse("wrong-epoch", "That grant is for a vault key that has since been replaced.");
  if (input.checkpoint !== undefined && input.checkpoint !== null) {
    const checkpoint = readCheckpoint(input.checkpoint);
    if (grant.vaultId !== checkpoint.vaultId) return refuse("wrong-vault", "That grant is for a different vault than the checkpoint.");
    if (grant.epoch < checkpoint.epoch) return refuse("rolled-back", "That grant is for a vault key that has since been replaced.");
  }
  const vaultKey = await vaultKeyFrom(grant, identity);
  try {
    return new Vault(grant.vaultId, grant.epoch, { key: await secretKey(vaultKey), grant, identity });
  } finally {
    wipe(vaultKey);
  }
}

/**
 * Lets another member in: answers a grant of this vault's key, sealed to
 * them and provably from the identity that opened this vault. Check their
 * fingerprint with them first; whoever holds that key can read the vault.
 * @param {{ vault: Vault, to: Member }} input
 * @returns {Promise<Grant>}
 */
export async function grantAccess(input) {
  const state = stateOf(input?.vault);
  const to = readMember(input?.to, "The new member");
  const vaultKey = await vaultKeyFrom(state.grant, state.identity);
  try {
    return await makeGrant(vaultKey, input.vault.vaultId, input.vault.epoch, state.identity, to);
  } finally {
    wipe(vaultKey);
  }
}

/**
 * Replaces the vault key, for when a member is removed or a key may have
 * leaked. Answers a new vault at the next epoch and a grant for each
 * member who stays (the caller's own first). Every item must then be
 * opened with the old vault and sealed again with the new one; until the
 * old items are deleted, whoever held the old key can still read them.
 * @param {{ vault: Vault, members: readonly Member[] }} input everyone who stays, other than the caller
 * @returns {Promise<{ vault: Vault, grants: Grant[] }>}
 */
export async function rotateVault(input) {
  const state = stateOf(input?.vault);
  if (!Array.isArray(input?.members)) return refuse("invalid-argument", "List the members who stay.");
  /** @type {Member[]} */
  const others = [];
  for (const one of input.members) {
    const who = readMember(one, "A member who stays");
    if (who.memberId === state.identity.memberId) continue;
    if (others.some((seen) => seen.memberId === who.memberId)) return refuse("invalid-argument", "A member is listed twice.");
    others.push(who);
  }
  if (input.vault.epoch >= MAX_EPOCH) return refuse("invalid-argument", "This vault can't be rotated again.");
  const made = await freshVault(input.vault.vaultId, input.vault.epoch + 1, state.identity, others);
  return { vault: made.vault, grants: made.grants };
}

/** What an item binds. A sealed item moved to another id, version, epoch or vault won't open. */
const itemContext = (/** @type {string} */ vaultId, /** @type {number} */ epoch, /** @type {string} */ itemId, /** @type {number} */ version) => [vaultId, String(epoch), itemId, String(version)];

/** Length, then the bytes, then zeros up to the next 64: hides a value's exact length. */
function pad(/** @type {Uint8Array} */ bytes) {
  const out = new Uint8Array(Math.ceil((4 + bytes.length) / PAD_TO) * PAD_TO);
  out.set(uint32(bytes.length), 0);
  out.set(bytes, 4);
  return out;
}

function unpad(/** @type {Uint8Array} */ padded) {
  if (padded.length < 4 || padded.length % PAD_TO !== 0) return null;
  const length = new DataView(padded.buffer, padded.byteOffset, 4).getUint32(0, false);
  if (length > padded.length - 4 || Math.ceil((4 + length) / PAD_TO) * PAD_TO !== padded.length) return null;
  for (let i = 4 + length; i < padded.length; i += 1) if (padded[i] !== 0) return null;
  return padded.subarray(4, 4 + length);
}

/**
 * Seals a value into the vault. `value` is anything JSON can hold, such as
 * `{ name, value, note }`. `id` names the record and `version` counts its
 * changes: use a new version each time a record's value changes.
 * @param {Vault} vault
 * @param {{ id: string, version: number, value: unknown }} item
 * @returns {Promise<SealedItem>}
 */
export async function seal(vault, item) {
  const state = stateOf(vault);
  const itemId = id(item?.id, "The item id");
  const version = count(item?.version, "The item version");
  /** @type {string | undefined} */
  let json;
  try {
    json = JSON.stringify(item.value);
  } catch {
    json = undefined; // a BigInt, or a value that refers to itself
  }
  if (json === undefined) return refuse("invalid-argument", "That value can't be stored as JSON.");
  const text = utf8(json);
  if (text.length > MAX_ITEM_BYTES) return refuse("too-large", `An item holds at most ${MAX_ITEM_BYTES} bytes.`);
  const padded = pad(text);
  try {
    const box = await sealBox(state.key, ITEM_PURPOSE, itemContext(vault.vaultId, vault.epoch, itemId, version), padded);
    return { v: FORMAT, type: "item", vaultId: vault.vaultId, epoch: vault.epoch, id: itemId, version, ...box };
  } finally {
    wipe(padded);
    wipe(text);
  }
}

/**
 * Opens a sealed item and answers its value. Say which record you asked
 * for with `expect.id`, and pass the vault's opened manifest as
 * `expect.manifest`: an item that is really a different record, an older
 * copy of this one, or one that was removed from the vault is then
 * refused. Without a manifest, `expect.version` does the same for a
 * version the caller remembers itself.
 * @param {Vault} vault
 * @param {SealedItem} sealed
 * @param {{ id: string, version?: number, manifest?: Manifest }} expect
 * @returns {Promise<unknown>}
 */
export async function open(vault, sealed, expect) {
  const state = stateOf(vault);
  const sent = envelope(sealed, "item");
  const vaultId = id(sent["vaultId"], "The item's vault id", "malformed");
  const epoch = count(sent["epoch"], "The item's epoch", "malformed");
  const itemId = id(sent["id"], "The item's id", "malformed");
  const version = count(sent["version"], "The item's version", "malformed");
  expected(vault, "item", { vaultId, epoch, itemId, version }, expect);
  const padded = await openBox(state.key, ITEM_PURPOSE, itemContext(vaultId, epoch, itemId, version), /** @type {Box} */ (/** @type {unknown} */ (sent)), MAX_ITEM_BYTES + 4 + PAD_TO);
  const text = padded ? unpad(padded) : null;
  if (!text) return refuse("open-failed", "That item could not be opened.");
  try {
    return JSON.parse(fromUtf8(text));
  } catch {
    return refuse("open-failed", "That item could not be opened.");
  } finally {
    wipe(padded);
  }
}

/**
 * Refuses an item or file that isn't the one asked for, at the version the
 * caller or the manifest expects, in this vault under this key.
 * @param {Vault} vault
 * @param {"item" | "file"} kind
 * @param {{ vaultId: string, epoch: number, itemId: string, version: number }} sent
 * @param {{ id: string, version?: number, manifest?: Manifest }} expect
 */
function expected(vault, kind, { vaultId, epoch, itemId, version }, expect) {
  const wantedId = id(expect?.id, `The expected ${kind} id`);
  if (vaultId !== vault.vaultId) return refuse("wrong-vault", `That ${kind} belongs to a different vault.`);
  if (epoch !== vault.epoch) return refuse("wrong-epoch", `That ${kind} was sealed under a different vault key.`);
  if (itemId !== wantedId) return refuse("wrong-record", `That ${kind} is not the record asked for.`);
  if (expect.version !== undefined && version !== count(expect.version, `The expected ${kind} version`)) return refuse("wrong-record", `That ${kind} is not the version asked for.`);
  if (expect.manifest !== undefined) {
    const listed = listedIn(expect.manifest, vault).get(itemId);
    if (listed === undefined) return refuse("wrong-record", `That ${kind} is not in the vault's manifest: it was removed, or never added.`);
    if (version < listed) return refuse("rolled-back", `That is an older copy of the ${kind} than the manifest lists.`);
    if (version > listed) return refuse("wrong-record", `That ${kind} is newer than the manifest lists. Open the newest manifest first.`);
  }
}

/** What a file binds: the same as an item, under its own purpose, so neither opens as the other. */
const fileContext = itemContext;

/**
 * Seals a file's bytes into the vault, for something too big to be an
 * item: a PDF, a scan, a spreadsheet. Answers the envelope, small and
 * safe to store as JSON, and the sealed body, to store as bytes beside
 * it. Neither opens without the other.
 *
 * `id` and `version` work as for `seal`: use a new version each time the
 * file's bytes change. Its name, type and anything else about it belong
 * in an item of their own; the envelope says only how big the body is,
 * to the nearest 64 bytes.
 * @param {Vault} vault
 * @param {{ id: string, version: number, bytes: Uint8Array }} file
 * @returns {Promise<{ sealed: SealedFile, body: Uint8Array }>}
 */
export async function sealFile(vault, file) {
  const state = stateOf(vault);
  const itemId = id(file?.id, "The file id");
  const version = count(file?.version, "The file version");
  if (!(file.bytes instanceof Uint8Array)) return refuse("invalid-argument", "The file's bytes must be a Uint8Array.");
  if (file.bytes.length > MAX_FILE_BYTES) return refuse("too-large", `A file holds at most ${MAX_FILE_BYTES} bytes.`);
  const padded = pad(file.bytes);
  try {
    const { salt, nonce, ct } = await sealRaw(state.key, FILE_PURPOSE, fileContext(vault.vaultId, vault.epoch, itemId, version), padded);
    return { sealed: { v: FORMAT, type: "file", vaultId: vault.vaultId, epoch: vault.epoch, id: itemId, version, salt: toBase64Url(salt), nonce: toBase64Url(nonce), size: ct.length }, body: ct };
  } finally {
    wipe(padded);
  }
}

/**
 * Checks a file envelope's shape.
 * @param {unknown} value
 * @returns {SealedFile}
 */
function readFile(value) {
  const sent = envelope(value, "file");
  const size = sent["size"];
  const largest = Math.ceil((4 + MAX_FILE_BYTES) / PAD_TO) * PAD_TO + TAG_BYTES;
  if (typeof size !== "number" || !Number.isSafeInteger(size) || size < PAD_TO + TAG_BYTES || size > largest || (size - TAG_BYTES) % PAD_TO !== 0) return refuse("malformed", "The file's size is not one a sealed file can have.");
  fromBase64Url(sent["salt"], { what: "The salt", length: SALT_BYTES });
  fromBase64Url(sent["nonce"], { what: "The nonce", length: NONCE_BYTES });
  return {
    v: FORMAT,
    type: "file",
    vaultId: id(sent["vaultId"], "The file's vault id", "malformed"),
    epoch: count(sent["epoch"], "The file's epoch", "malformed"),
    id: id(sent["id"], "The file's id", "malformed"),
    version: count(sent["version"], "The file's version", "malformed"),
    salt: /** @type {string} */ (sent["salt"]),
    nonce: /** @type {string} */ (sent["nonce"]),
    size,
  };
}

/**
 * Opens a sealed file and answers its bytes. `expect` works as for `open`.
 * A body that is not the one sealed with this envelope, or has had a byte
 * changed, is refused.
 * @param {Vault} vault
 * @param {SealedFile} sealed
 * @param {Uint8Array} body
 * @param {{ id: string, version?: number, manifest?: Manifest }} expect
 * @returns {Promise<Uint8Array>}
 */
export async function openFile(vault, sealed, body, expect) {
  const state = stateOf(vault);
  const file = readFile(sealed);
  expected(vault, "file", { vaultId: file.vaultId, epoch: file.epoch, itemId: file.id, version: file.version }, expect);
  if (!(body instanceof Uint8Array)) return refuse("invalid-argument", "The sealed body must be a Uint8Array.");
  if (body.length !== file.size) return refuse("malformed", "The sealed body is not the size its envelope says.");
  const box = { salt: fromBase64Url(file.salt, { what: "The salt", length: SALT_BYTES }), nonce: fromBase64Url(file.nonce, { what: "The nonce", length: NONCE_BYTES }), ct: body };
  const padded = await openRaw(state.key, FILE_PURPOSE, fileContext(file.vaultId, file.epoch, file.id, file.version), box);
  const bytes = padded ? unpad(padded) : null;
  if (!bytes) return refuse("open-failed", "That file could not be opened.");
  try {
    return bytes.slice();
  } finally {
    wipe(padded);
  }
}

/** What a manifest binds. */
const manifestContext = (/** @type {string} */ vaultId, /** @type {number} */ epoch, /** @type {number} */ serial) => [vaultId, String(epoch), String(serial)];

/**
 * An opened manifest's listing, once it is known to describe this vault
 * under this vault key.
 * @param {Manifest} manifest @param {Vault} vault
 */
function listedIn(manifest, vault) {
  const listing = listingOf(manifest);
  if (manifest.vaultId !== vault.vaultId) return refuse("wrong-vault", "That manifest belongs to a different vault.");
  if (manifest.epoch !== vault.epoch) return refuse("wrong-epoch", "That manifest was sealed under a different vault key.");
  return listing;
}

/**
 * Records a change to what the vault holds. Answers the manifest to store
 * in place of the old one, and the same manifest opened; save its
 * `checkpoint` on this device.
 *
 * `previous` is the opened manifest this change follows, or null for a
 * vault that has never had one. `changes.set` gives each new or changed
 * item's id and its new version; `changes.remove` lists ids deleted from
 * the vault. Call this for every change, after sealing the items: an item
 * the manifest doesn't list, or lists at another version, won't open
 * against it.
 *
 * After `rotateVault`, pass the new vault and the old vault's manifest.
 * Set every item as it is sealed again under the new key; its version may
 * stay the same then, and at no other time.
 *
 * Two members who change the vault at once both make the same serial. The
 * server must store a manifest only if its serial is one more than the
 * stored one's, and the member who loses opens the winner's and tries
 * again. Save the checkpoint only once the server has stored the manifest:
 * a checkpoint for one that lost would refuse the winner's as `forked`.
 * @param {Vault} vault
 * @param {Manifest | null} previous
 * @param {{ set?: Readonly<Record<string, number>> | ReadonlyMap<string, number>, remove?: readonly string[] }} [changes]
 * @returns {Promise<{ sealed: SealedManifest, manifest: Manifest }>}
 */
export async function updateManifest(vault, previous, changes) {
  const state = stateOf(vault);
  if (previous === undefined) return refuse("invalid-argument", "Pass the manifest this change follows, or null if the vault has never had one.");
  /** @type {ReadonlyMap<string, number>} */
  let before = new Map();
  let serial = 0;
  let sameKey = true;
  if (previous !== null) {
    before = listingOf(previous);
    if (previous.vaultId !== vault.vaultId) return refuse("wrong-vault", "That manifest belongs to a different vault.");
    if (previous.epoch > vault.epoch) return refuse("wrong-epoch", "That manifest was sealed under a newer vault key than this vault holds.");
    serial = previous.serial;
    sameKey = previous.epoch === vault.epoch;
  }
  const listing = changedListing(before, sameKey, changes);
  const next = nextSerial(serial);
  const text = utf8(encodeListing(listing));
  if (text.length > MAX_ITEM_BYTES) return refuse("too-large", `A manifest holds at most ${MAX_ITEM_BYTES} bytes.`);
  const box = await sealBox(state.key, MANIFEST_PURPOSE, manifestContext(vault.vaultId, vault.epoch, next), pad(text));
  const manifest = new Manifest(vault.vaultId, vault.epoch, next, await manifestDigest(vault.vaultId, vault.epoch, next, box), listing);
  return { sealed: { v: FORMAT, type: "manifest", vaultId: vault.vaultId, epoch: vault.epoch, serial: next, ...box }, manifest };
}

/**
 * Opens the vault's manifest. `expect.checkpoint` is what this device
 * stored from the last manifest it opened, or null if it has never opened
 * one for this vault: a manifest older than the checkpoint is refused, so
 * a server can't present an earlier state of the vault as the current one.
 * So is a different manifest with the checkpoint's own serial (`forked`):
 * two members changed the vault at once and the server kept both, or made
 * it look that way. Save the answer's `checkpoint` on this device afterwards.
 *
 * A device with no checkpoint has nothing to compare against and takes the
 * first manifest it is given. Pass null only then.
 * @param {Vault} vault
 * @param {SealedManifest} sealed
 * @param {{ checkpoint: Checkpoint | null }} expect
 * @returns {Promise<Manifest>}
 */
export async function openManifest(vault, sealed, expect) {
  const state = stateOf(vault);
  const sent = envelope(sealed, "manifest");
  const vaultId = id(sent["vaultId"], "The manifest's vault id", "malformed");
  const epoch = count(sent["epoch"], "The manifest's epoch", "malformed");
  const serial = count(sent["serial"], "The manifest's serial", "malformed");
  if (expect?.checkpoint === undefined) return refuse("invalid-argument", "Pass the checkpoint this device stored, or null if it has never opened this vault's manifest.");
  const checkpoint = expect.checkpoint === null ? null : readCheckpoint(expect.checkpoint);
  if (vaultId !== vault.vaultId) return refuse("wrong-vault", "That manifest belongs to a different vault.");
  if (checkpoint && checkpoint.vaultId !== vaultId) return refuse("wrong-vault", "That checkpoint belongs to a different vault.");
  if (epoch !== vault.epoch) return refuse("wrong-epoch", "That manifest was sealed under a different vault key.");
  if (checkpoint && isBehind(epoch, serial, checkpoint)) return refuse("rolled-back", "That manifest is older than one this device has already seen.");
  const padded = await openBox(state.key, MANIFEST_PURPOSE, manifestContext(vaultId, epoch, serial), /** @type {Box} */ (/** @type {unknown} */ (sent)), MAX_ITEM_BYTES + 4 + PAD_TO);
  const text = padded ? unpad(padded) : null;
  const listing = text ? decodeListing(utf8Text(text)) : null;
  if (!listing) return refuse("open-failed", "That manifest could not be opened.");
  const digest = await manifestDigest(vaultId, epoch, serial, /** @type {Box} */ (/** @type {unknown} */ (sent)));
  if (checkpoint && checkpoint.epoch === epoch && checkpoint.serial === serial && checkpoint.digest !== digest) {
    return refuse("forked", "That is a different manifest from the one this device saw under the same serial.");
  }
  return new Manifest(vaultId, epoch, serial, digest, listing);
}

/** @param {Uint8Array} bytes */
function utf8Text(bytes) {
  try {
    return fromUtf8(bytes);
  } catch {
    return "";
  }
}

/**
 * Replaces the vault key and moves everything to it: for removing a
 * member, or when a key may have leaked. One call in place of
 * `rotateVault`, sealing each item and file again and carrying the
 * manifest over, so that nothing is left behind under the old key by
 * mistake.
 *
 * Give the vault's opened manifest and every sealed item and file it
 * lists, no more and no fewer; with one missing, nothing is done. Answers
 * the new vault, a grant for each member who stays (the caller's own
 * first), every item and file sealed under the new key at the version it
 * had, and the manifest carried over. Store all of them in place of the
 * old ones, then delete the old grants, items and files: until then,
 * whoever held the old key can still read them.
 *
 * `exposed` lists every item and file the old key could open. Whoever is
 * being removed may have read each of them, and earlier values too.
 * Change those keys and passwords where they come from; sealing them
 * again does not make them secret from someone who has seen them.
 * @param {{ vault: Vault, members: readonly Member[], manifest: Manifest | null, items: readonly SealedItem[], files?: readonly { sealed: SealedFile, body: Uint8Array }[] }} input `members` is everyone who stays, other than the caller
 * @returns {Promise<{ vault: Vault, grants: Grant[], items: SealedItem[], files: { sealed: SealedFile, body: Uint8Array }[], sealed: SealedManifest, manifest: Manifest, exposed: string[] }>}
 */
export async function rekeyVault(input) {
  const old = input?.vault;
  stateOf(old);
  if (input.manifest === undefined) return refuse("invalid-argument", "Pass the vault's manifest, or null if it has never had one.");
  if (!Array.isArray(input.items)) return refuse("invalid-argument", "Give every sealed item the manifest lists.");
  if (input.files !== undefined && !Array.isArray(input.files)) return refuse("invalid-argument", "Give every sealed file the manifest lists, as { sealed, body }.");
  /** @type {ReadonlyMap<string, number>} */
  const listing = input.manifest === null ? new Map() : listedIn(input.manifest, old);
  /** @type {Set<string>} */
  const given = new Set();
  /** @param {string} itemId */
  const take = (itemId) => {
    if (given.has(itemId)) return refuse("invalid-argument", "An item or file is given twice.");
    if (!listing.has(itemId)) return refuse("invalid-argument", "An item or file is given that the manifest doesn't list.");
    given.add(itemId);
    return itemId;
  };
  const itemIds = input.items.map((sealed) => take(id(envelope(sealed, "item")["id"], "An item's id", "malformed")));
  const files = input.files ?? [];
  const fileIds = files.map((one) => take(id(envelope(one?.sealed, "file")["id"], "A file's id", "malformed")));
  if (given.size !== listing.size) return refuse("invalid-argument", "An item or file the manifest lists is missing. Nothing was changed.");
  const manifest = /** @type {Manifest} */ (input.manifest);
  // Open everything before making a new key, so a bad item stops it early.
  /** @type {{ id: string, version: number, value: unknown }[]} */
  const opened = [];
  for (const [i, itemId] of itemIds.entries()) {
    opened.push({ id: itemId, version: /** @type {number} */ (listing.get(itemId)), value: await open(old, /** @type {SealedItem} */ (input.items[i]), { id: itemId, manifest }) });
  }
  /** @type {{ id: string, version: number, bytes: Uint8Array }[]} */
  const openedFiles = [];
  for (const [i, fileId] of fileIds.entries()) {
    const one = /** @type {{ sealed: SealedFile, body: Uint8Array }} */ (files[i]);
    openedFiles.push({ id: fileId, version: /** @type {number} */ (listing.get(fileId)), bytes: await openFile(old, one.sealed, one.body, { id: fileId, manifest }) });
  }
  const rotated = await rotateVault({ vault: old, members: input.members });
  /** @type {SealedItem[]} */
  const items = [];
  for (const item of opened) items.push(await seal(rotated.vault, item));
  /** @type {{ sealed: SealedFile, body: Uint8Array }[]} */
  const resealed = [];
  for (const file of openedFiles) {
    resealed.push(await sealFile(rotated.vault, file));
    wipe(file.bytes);
  }
  const carried = await updateManifest(rotated.vault, input.manifest, { set: listing });
  return { vault: rotated.vault, grants: rotated.grants, items, files: resealed, sealed: carried.sealed, manifest: carried.manifest, exposed: [...listing.keys()].sort() };
}
