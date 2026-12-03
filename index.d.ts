// Types for open.vault. The library itself is plain JavaScript.

/** A member as others see them: who they are and their public key. */
export interface Member {
  readonly memberId: string;
  /** An uncompressed P-256 point, base64url. */
  readonly publicKey: string;
}

/** A sealed box: salt, nonce and ciphertext, each base64url. */
export interface Box {
  readonly salt: string;
  readonly nonce: string;
  readonly ct: string;
}

/** A person's identity as stored. Safe to hand to a server. */
export interface IdentityRecord {
  readonly v: 1;
  readonly type: "identity";
  readonly memberId: string;
  readonly publicKey: string;
  /** Absent on an identity that unlocks by passkey only. */
  readonly passphrase?: Box & { readonly kdf: "pbkdf2-sha256"; readonly iterations: number; readonly kdfSalt: string };
  /** One box for each passkey that unlocks this identity. Absent when there are none. */
  readonly passkeys?: readonly (Box & { readonly credentialId: string })[];
  readonly recovery: Box;
}

/** A passkey as the app got it from WebAuthn. */
export interface Passkey {
  /** The credential's id, base64url, as WebAuthn gives it in `credential.id`. */
  readonly credentialId: string;
  /** The 32 bytes from `prf.results.first`. The library copies them; wipe yours. */
  readonly secret: Uint8Array | ArrayBuffer;
}

/** The vault key, sealed for one member by another. Safe to hand to a server. */
export interface Grant extends Box {
  readonly v: 1;
  readonly type: "grant";
  readonly vaultId: string;
  readonly epoch: number;
  readonly from: Member;
  readonly to: Member;
  readonly ephemeralKey: string;
}

/** One sealed value. Safe to hand to a server. */
export interface SealedItem extends Box {
  readonly v: 1;
  readonly type: "item";
  readonly vaultId: string;
  readonly epoch: number;
  readonly id: string;
  readonly version: number;
}

/**
 * A sealed file's envelope. Safe to hand to a server. Its body, the
 * ciphertext, is stored beside it as bytes; neither opens without the other.
 */
export interface SealedFile {
  readonly v: 1;
  readonly type: "file";
  readonly vaultId: string;
  readonly epoch: number;
  readonly id: string;
  readonly version: number;
  readonly salt: string;
  readonly nonce: string;
  /** The body's length in bytes: the file's length plus 4, rounded up to 64, plus the 16-byte tag. */
  readonly size: number;
}

/** A sealed file and its body, as `sealFile` answers and `openFile` takes. */
export interface SealedFileWithBody {
  readonly sealed: SealedFile;
  readonly body: Uint8Array;
}

/** What a vault holds, sealed: every item id and its current version. Safe to hand to a server. */
export interface SealedManifest extends Box {
  readonly v: 1;
  readonly type: "manifest";
  readonly vaultId: string;
  readonly epoch: number;
  /** Goes up by one with every change to the vault. */
  readonly serial: number;
}

/**
 * The newest manifest a device has seen. Not secret, but it must be stored
 * on the device, where the server can't change it.
 */
export interface Checkpoint {
  readonly v: 1;
  readonly type: "checkpoint";
  readonly vaultId: string;
  readonly epoch: number;
  readonly serial: number;
  /** Names the one sealed manifest the device opened. */
  readonly digest: string;
}

export type Credential = { readonly passphrase: string } | { readonly recoveryCode: string } | { readonly passkey: Passkey };

export type VaultErrorCode =
  | "invalid-argument"
  | "malformed"
  | "unsupported"
  | "passphrase-too-short"
  | "unlock-failed"
  | "open-failed"
  | "not-for-you"
  | "untrusted-sender"
  | "wrong-vault"
  | "wrong-epoch"
  | "wrong-record"
  | "rolled-back"
  | "forked"
  | "locked"
  | "too-large";

export class VaultError extends Error {
  readonly code: VaultErrorCode;
  constructor(code: VaultErrorCode, message: string);
}

/** An unlocked identity. Its private key can be used but not read out. */
export class Identity {
  readonly memberId: string;
  readonly publicKey: string;
  readonly member: Member;
  readonly locked: boolean;
  /** Drops the private key. */
  lock(): void;
}

/** An open vault. Its key can be used but not read out. */
export class Vault {
  readonly vaultId: string;
  /** The vault key's generation; it goes up by one each time the key is replaced. */
  readonly epoch: number;
  readonly locked: boolean;
  /** Drops the vault key. */
  lock(): void;
}

/** An opened manifest: the ids in a vault and the current version of each. */
export class Manifest {
  readonly vaultId: string;
  readonly epoch: number;
  readonly serial: number;
  /** Names the one sealed manifest this was opened from. */
  readonly digest: string;
  /** How many items the vault holds. */
  readonly size: number;
  /** What to store on this device, in place of the checkpoint it has. */
  readonly checkpoint: Checkpoint;
  /** Every item id in the vault, sorted. */
  ids(): string[];
  /** The current version of an item, or undefined if the vault doesn't hold it. */
  versionOf(itemId: string): number | undefined;
}

export const FORMAT_VERSION: 1;
export const PASSPHRASE_ITERATIONS: number;
export const MAX_PASSPHRASE_ITERATIONS: number;
export const MIN_PASSPHRASE_LENGTH: number;
export const MAX_ITEM_BYTES: number;
/** The largest file `sealFile` takes: 64 MiB. */
export const MAX_FILE_BYTES: number;

/** Makes a passphrase of random words: 6 by default, up to 24. Six words are one of about 7 x 10^19. */
export function generatePassphrase(options?: { words?: number }): string;
/** What to pass WebAuthn as `extensions.prf.eval.first`, at registration and at every sign-in. */
export function passkeyPrfInput(): Uint8Array;
/** Makes a new identity from a passphrase, a passkey, or both. Show `recoveryCode` to the person once; store `record`. */
export function createIdentity(input: { memberId: string; passphrase?: string; passkey?: Passkey }): Promise<{ record: IdentityRecord; recoveryCode: string; identity: Identity }>;
/** Lets a passkey unlock this identity as well. Answers the record to store in place of the old one. */
export function addPasskey(record: IdentityRecord, credential: Credential, passkey: Passkey): Promise<IdentityRecord>;
/** Takes a passkey's box out of the record. Refuses the last way in besides the recovery code. */
export function removePasskey(record: IdentityRecord, credentialId: string): IdentityRecord;
/** Takes the passphrase's box out of the record, once a passkey unlocks it. Copies of the record made earlier still hold it. */
export function removePassphrase(record: IdentityRecord): IdentityRecord;
/** Unlocks a stored identity with its passphrase, a passkey or its recovery code. */
export function unlockIdentity(record: IdentityRecord, credential: Credential): Promise<Identity>;
/** Sets a new passphrase, or a first one. Answers the record to store in place of the old one. */
export function changePassphrase(record: IdentityRecord, credential: Credential, newPassphrase: string): Promise<IdentityRecord>;
/** Makes a new recovery code; the old one stops working once the new record replaces the old. */
export function replaceRecoveryCode(record: IdentityRecord, credential: Credential): Promise<{ record: IdentityRecord; recoveryCode: string }>;
/** A short code two people compare before one trusts the other's key. */
export function fingerprint(member: Member): Promise<string>;

/** A short code for a vault's state as a device last saw it, for two people to compare. */
export function checkpointCode(checkpoint: Checkpoint): Promise<string>;
/** Locks identities and vaults after `afterMs` without a `touch()`, and when the page is put away. */
export function lockWhenIdle(input: { lock: readonly (Identity | Vault)[]; afterMs: number; onLock?: () => void; onPageHide?: boolean }): { touch(): void; lockNow(): void; stop(): void; readonly active: boolean };
/** Makes a new vault with one member. Store `grant`. */
export function createVault(input: { vaultId: string; identity: Identity }): Promise<{ vault: Vault; grant: Grant }>;
/** Opens a vault from the grant addressed to this identity. `trusted` lists members whose fingerprints were checked; `checkpoint` is what this device stored last. */
export function openVault(input: { grant: Grant; identity: Identity; trusted?: readonly Member[]; vaultId?: string; atLeastEpoch?: number; checkpoint?: Checkpoint | null }): Promise<Vault>;
/** A grant of this vault's key for another member. Check their fingerprint first. */
export function grantAccess(input: { vault: Vault; to: Member }): Promise<Grant>;
/** Replaces the vault key. Answers the new vault and a grant for each member who stays, the caller's first. */
export function rotateVault(input: { vault: Vault; members: readonly Member[] }): Promise<{ vault: Vault; grants: Grant[] }>;
/** Replaces the vault key and moves every item, file and the manifest to it, in one call. `exposed` lists what the old key could open. */
export function rekeyVault(input: { vault: Vault; members: readonly Member[]; manifest: Manifest | null; items: readonly SealedItem[]; files?: readonly SealedFileWithBody[] }): Promise<{ vault: Vault; grants: Grant[]; items: SealedItem[]; files: SealedFileWithBody[]; sealed: SealedManifest; manifest: Manifest; exposed: string[] }>;
/** Seals a JSON value into the vault. */
export function seal(vault: Vault, item: { id: string; version: number; value: unknown }): Promise<SealedItem>;
/** Opens a sealed item and answers its value. Pass the vault's opened manifest so an older or removed copy is refused. */
export function open(vault: Vault, sealed: SealedItem, expect: { id: string; version?: number; manifest?: Manifest }): Promise<unknown>;
/** Seals a file's bytes, up to 64 MiB. Store `sealed` as JSON and `body` as bytes. Keep its name and type in an item. */
export function sealFile(vault: Vault, file: { id: string; version: number; bytes: Uint8Array }): Promise<SealedFileWithBody>;
/** Opens a sealed file and answers its bytes. `expect` works as for `open`. */
export function openFile(vault: Vault, sealed: SealedFile, body: Uint8Array, expect: { id: string; version?: number; manifest?: Manifest }): Promise<Uint8Array>;
/** Records a change to what the vault holds. `previous` is the manifest it follows, or null for the first. Store `sealed`; save `manifest.checkpoint` on the device. */
export function updateManifest(vault: Vault, previous: Manifest | null, changes?: { set?: Readonly<Record<string, number>> | ReadonlyMap<string, number>; remove?: readonly string[] }): Promise<{ sealed: SealedManifest; manifest: Manifest }>;
/** Opens the vault's manifest, refusing one older than the checkpoint, or a different one with the checkpoint's serial. Pass null only on a device that has never opened this vault's manifest. */
export function openManifest(vault: Vault, sealed: SealedManifest, expect: { checkpoint: Checkpoint | null }): Promise<Manifest>;
