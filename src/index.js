// open.vault: share secrets between a few people so that the server
// storing them holds only ciphertext. Web Crypto only, no dependencies.
// See docs/DESIGN.md for what each envelope binds and what this does not
// protect against.
export { VaultError } from "./errors.js";
export { addPasskey, changePassphrase, createIdentity, fingerprint, generatePassphrase, Identity, MAX_PASSPHRASE_ITERATIONS, MIN_PASSPHRASE_LENGTH, PASSPHRASE_ITERATIONS, passkeyPrfInput, removePassphrase, removePasskey, replaceRecoveryCode, unlockIdentity } from "./identity.js";
export { lockWhenIdle } from "./idle.js";
export { checkpointCode, Manifest } from "./manifest.js";
export { createVault, grantAccess, MAX_FILE_BYTES, MAX_ITEM_BYTES, open, openFile, openManifest, openVault, rekeyVault, rotateVault, seal, sealFile, updateManifest, Vault } from "./vault.js";

/** The envelope format this library writes and reads. */
export const FORMAT_VERSION = 1;
