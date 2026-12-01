// One error type for everything the library refuses. `code` is stable and
// meant for programs; `message` is for people reading a log.

/** @typedef {"invalid-argument" | "malformed" | "unsupported" | "passphrase-too-short" | "unlock-failed" | "open-failed" | "not-for-you" | "untrusted-sender" | "wrong-vault" | "wrong-epoch" | "wrong-record" | "rolled-back" | "forked" | "locked" | "too-large"} VaultErrorCode */

export class VaultError extends Error {
  /**
   * @param {VaultErrorCode} code
   * @param {string} message
   */
  constructor(code, message) {
    super(message);
    this.name = "VaultError";
    /** @type {VaultErrorCode} */
    this.code = code;
  }
}

/**
 * @param {VaultErrorCode} code
 * @param {string} message
 * @returns {never}
 */
export function refuse(code, message) {
  throw new VaultError(code, message);
}
