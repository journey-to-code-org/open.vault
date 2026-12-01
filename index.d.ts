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
  readonly passphrase: Box & { readonly kdf: "pbkdf2-sha256"; readonly iterations: number; readonly kdfSalt: string };
  readonly recovery: Box;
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

export type Credential = { readonly passphrase: string } | { readonly recoveryCode: string };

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

export const FORMAT_VERSION: 1;
export const PASSPHRASE_ITERATIONS: number;
export const MAX_PASSPHRASE_ITERATIONS: number;
export const MIN_PASSPHRASE_LENGTH: number;
export const MAX_ITEM_BYTES: number;

/** Makes a new identity. Show `recoveryCode` to the person once; store `record`. */
export function createIdentity(input: { memberId: string; passphrase: string }): Promise<{ record: IdentityRecord; recoveryCode: string; identity: Identity }>;
/** Unlocks a stored identity with its passphrase or recovery code. */
export function unlockIdentity(record: IdentityRecord, credential: Credential): Promise<Identity>;
/** Sets a new passphrase. Answers the record to store in place of the old one. */
export function changePassphrase(record: IdentityRecord, credential: Credential, newPassphrase: string): Promise<IdentityRecord>;
/** Makes a new recovery code; the old one stops working once the new record replaces the old. */
export function replaceRecoveryCode(record: IdentityRecord, credential: Credential): Promise<{ record: IdentityRecord; recoveryCode: string }>;
/** A short code two people compare before one trusts the other's key. */
export function fingerprint(member: Member): Promise<string>;

/** Makes a new vault with one member. Store `grant`. */
export function createVault(input: { vaultId: string; identity: Identity }): Promise<{ vault: Vault; grant: Grant }>;
/** Opens a vault from the grant addressed to this identity. `trusted` lists members whose fingerprints were checked. */
export function openVault(input: { grant: Grant; identity: Identity; trusted?: readonly Member[]; vaultId?: string; atLeastEpoch?: number }): Promise<Vault>;
/** A grant of this vault's key for another member. Check their fingerprint first. */
export function grantAccess(input: { vault: Vault; to: Member }): Promise<Grant>;
/** Replaces the vault key. Answers the new vault and a grant for each member who stays, the caller's first. */
export function rotateVault(input: { vault: Vault; members: readonly Member[] }): Promise<{ vault: Vault; grants: Grant[] }>;
/** Seals a JSON value into the vault. */
export function seal(vault: Vault, item: { id: string; version: number; value: unknown }): Promise<SealedItem>;
/** Opens a sealed item and answers its value. */
export function open(vault: Vault, sealed: SealedItem, expect: { id: string; version?: number }): Promise<unknown>;
