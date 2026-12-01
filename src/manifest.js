// What a vault holds right now, and the newest state a device has seen.
//
// A sealed item proves it came from a member, but not that it is current:
// a server can hand back last month's genuine copy, or leave an item out,
// or bring back one that was deleted. A manifest closes that. It lists
// every item id in the vault with its current version, carries a serial
// number that goes up with every change, and is sealed under the vault key
// like anything else (see vault.js). A device keeps a checkpoint, a few
// plain values saying which manifest it saw last, and refuses an older one,
// or a different one passed off under the same serial.
//
// This module holds the plain parts: the listing, its JSON form, and the
// checkpoint. Nothing here touches a key.
import { encodeContext, fromBase64Url, grouped, toBase32, toBase64Url } from "./bytes.js";
import { count, envelope, FORMAT, id, MAX_EPOCH } from "./check.js";
import { refuse } from "./errors.js";

const subtle = globalThis.crypto.subtle;
const DIGEST_PURPOSE = "open.vault/checkpoint/v1";
const CODE_PURPOSE = "open.vault/checkpoint-code/v1";
const DIGEST_BYTES = 32;
const CODE_BITS = 100;

/** @typedef {{ v: 1, type: "checkpoint", vaultId: string, epoch: number, serial: number, digest: string }} Checkpoint */

/** @type {WeakMap<Manifest, Map<string, number>>} */
const listings = new WeakMap();

/** An opened manifest: the ids in a vault and the current version of each. */
export class Manifest {
  /** @param {string} vaultId @param {number} epoch @param {number} serial @param {string} digest @param {Map<string, number>} listing */
  constructor(vaultId, epoch, serial, digest, listing) {
    /** @readonly */ this.vaultId = vaultId;
    /** The vault key generation this manifest was sealed under. @readonly */
    this.epoch = epoch;
    /** Goes up by one with every change to the vault. @readonly */
    this.serial = serial;
    /** Names the one sealed manifest this was opened from. @readonly */
    this.digest = digest;
    listings.set(this, new Map(listing));
    Object.freeze(this);
  }
  /** How many items the vault holds. */
  get size() {
    return listingOf(this).size;
  }
  /** Every item id in the vault, sorted. */
  ids() {
    return [...listingOf(this).keys()].sort();
  }
  /** The current version of an item, or undefined if the vault doesn't hold it. @param {string} itemId */
  versionOf(itemId) {
    return listingOf(this).get(itemId);
  }
  /**
   * What to store on this device, in place of the checkpoint it has. It is
   * not secret, but it must be kept where the server can't change it.
   * @returns {Checkpoint}
   */
  get checkpoint() {
    return { v: FORMAT, type: "checkpoint", vaultId: this.vaultId, epoch: this.epoch, serial: this.serial, digest: this.digest };
  }
}

/** For this package's own modules only. @param {unknown} manifest */
export function listingOf(manifest) {
  const listing = manifest instanceof Manifest ? listings.get(manifest) : undefined;
  return listing ?? refuse("invalid-argument", "An opened manifest is needed.");
}

/**
 * A checkpoint as the device stored it.
 * @param {unknown} value
 * @returns {Checkpoint}
 */
export function readCheckpoint(value) {
  const sent = envelope(value, "checkpoint");
  return {
    v: FORMAT,
    type: "checkpoint",
    vaultId: id(sent["vaultId"], "The checkpoint's vault id", "malformed"),
    epoch: count(sent["epoch"], "The checkpoint's epoch", "malformed"),
    serial: count(sent["serial"], "The checkpoint's serial", "malformed"),
    digest: toBase64Url(fromBase64Url(sent["digest"], { what: "The checkpoint's digest", length: DIGEST_BYTES })),
  };
}

/**
 * Names one sealed manifest: SHA-256 over everything in its envelope. Two
 * devices that opened the same stored manifest get the same digest; two
 * manifests made separately never do, even with the same listing.
 * @param {string} vaultId @param {number} epoch @param {number} serial
 * @param {{ salt: string, nonce: string, ct: string }} box already checked to be canonical base64url
 */
export async function manifestDigest(vaultId, epoch, serial, box) {
  return toBase64Url(new Uint8Array(await subtle.digest("SHA-256", encodeContext([DIGEST_PURPOSE, vaultId, String(epoch), String(serial), box.salt, box.nonce, box.ct]))));
}

/**
 * A short code for the state of a vault as one device last saw it. Two
 * people whose devices show the same serial read their codes to each
 * other: the same code means the server has shown both the same vault. It
 * is also how to check a new device, which has no checkpoint of its own to
 * go by, against one that has. 100 bits, as 20 characters in four groups.
 * @param {Checkpoint} checkpoint
 * @returns {Promise<string>}
 */
export async function checkpointCode(checkpoint) {
  const read = readCheckpoint(checkpoint);
  const digest = new Uint8Array(await subtle.digest("SHA-256", encodeContext([CODE_PURPOSE, read.vaultId, String(read.epoch), String(read.serial), read.digest])));
  return grouped(toBase32(digest, CODE_BITS), 5);
}

/**
 * Whether a manifest is older than the one a checkpoint records. A newer
 * vault key always counts as newer; under the same key, the serial decides.
 * @param {number} epoch @param {number} serial @param {Checkpoint} checkpoint
 */
export function isBehind(epoch, serial, checkpoint) {
  return epoch < checkpoint.epoch || (epoch === checkpoint.epoch && serial < checkpoint.serial);
}

/**
 * The listing as the text that gets sealed: `{"items":{"<id>":<version>,...}}`.
 * @param {ReadonlyMap<string, number>} listing
 */
export function encodeListing(listing) {
  return JSON.stringify({ items: Object.fromEntries(listing) });
}

/**
 * Reads that text back, or answers null if it is anything else.
 * @param {string} text
 * @returns {Map<string, number> | null}
 */
export function decodeListing(text) {
  try {
    const parsed = JSON.parse(text);
    if (!isRecord(parsed) || Object.keys(parsed).length !== 1 || !isRecord(parsed["items"])) return null;
    /** @type {Map<string, number>} */
    const listing = new Map();
    for (const [itemId, version] of Object.entries(parsed["items"])) listing.set(id(itemId, "An item id", "malformed"), count(version, "An item version", "malformed"));
    return listing;
  } catch {
    return null;
  }
}

/** @param {unknown} value @returns {value is Record<string, unknown>} */
const isRecord = (value) => typeof value === "object" && value !== null && !Array.isArray(value);

/**
 * The listing after a change. A version may never go back, and under the
 * same vault key it must go up: two different values with one id and
 * version would let a server choose which to serve.
 * @param {ReadonlyMap<string, number>} before
 * @param {boolean} sameKey whether the vault key is the one `before` was sealed under
 * @param {{ set?: unknown, remove?: unknown } | null | undefined} changes
 */
export function changedListing(before, sameKey, changes) {
  const listing = new Map(before);
  const remove = changes?.remove ?? [];
  if (!Array.isArray(remove)) return refuse("invalid-argument", "List the item ids to remove.");
  for (const one of remove) {
    if (!listing.delete(id(one, "An item id to remove"))) return refuse("invalid-argument", "An item to remove is not in the manifest.");
  }
  const set = changes?.set ?? {};
  if (!isRecord(set)) return refuse("invalid-argument", "Give the items to set as ids with their new versions.");
  for (const [one, value] of set instanceof Map ? set : Object.entries(set)) {
    const itemId = id(one, "An item id to set");
    const version = count(value, "An item's new version");
    const current = listing.get(itemId);
    if (current !== undefined && (sameKey ? version <= current : version < current)) {
      return refuse("invalid-argument", "An item's version must go up each time its value changes.");
    }
    listing.set(itemId, version);
  }
  return listing;
}

/** @param {number} serial */
export function nextSerial(serial) {
  return serial >= MAX_EPOCH ? refuse("invalid-argument", "This vault's manifest can't be updated again.") : serial + 1;
}
