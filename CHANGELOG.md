# Changelog

All notable changes to open.vault are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow
[Semantic Versioning](https://semver.org/). The envelope format has its own
version number, in every envelope's `v`.

## [Unreleased]

Envelope format 1 gains one envelope type, the file. Everything written by
0.2.0 still opens, and 0.2.0 reads everything this writes except files.

### Added

- **Files.** `sealFile` seals bytes too big to be an item, up to 64 MiB
  (`MAX_FILE_BYTES`): a PDF, a scan, a spreadsheet. It answers a small
  envelope to store as JSON and the sealed body to store as bytes beside
  it; `openFile` takes both. A file binds its vault, epoch, id and version
  like an item, under its own purpose, so neither kind opens as the other.
  Its length shows only to the nearest 64 bytes, and its name and type are
  left to an item of the caller's.
- **`rekeyVault` moves files too**, given as `files: [{ sealed, body }]`,
  and answers them sealed under the new key. Without `files` it answers an
  empty list.
- Test vectors and the reference implementation cover files.

## [0.2.0] - 2026-12-01

The first version on npm, as `@journey-to-code/open.vault`. The bare name
is too close to a package someone else already holds there.

Envelope format 1 gains one envelope type, the manifest, and identity
records gain optional passkey boxes. Everything written by 0.1.0 still
opens. A record with no passphrase box is not readable by 0.1.0.

### Added

- **Manifests and checkpoints**, against rollback. `updateManifest` seals a
  list of every item in the vault and its current version, with a serial
  that goes up on every change. `openManifest` refuses one older than the
  checkpoint a device stored, and `open` takes the opened manifest and
  refuses an older copy of an item, a removed item, or one never listed.
  `openVault` takes the checkpoint too, in place of `atLeastEpoch`.
- **`generatePassphrase`** makes a passphrase of six or more random words
  from the BIP-39 English list.
- **Checkpoints name their manifest.** A checkpoint carries a digest of
  the sealed manifest, and `openManifest` refuses a different manifest
  under the same serial as `forked`. `checkpointCode` gives a short code
  for two people to compare, and for checking a new device.
- **`rekeyVault`** removes a member in one call: a new key, every item
  sealed again, the manifest carried over, and the list of items the old
  key could open.
- **Passkeys.** An identity record can hold a box for each passkey, sealed
  under the bytes its authenticator answers with (WebAuthn PRF). An
  identity made with a passkey and no passphrase has nothing to guess.
  `addPasskey`, `removePasskey`, `removePassphrase`, `passkeyPrfInput`.
- **`lockWhenIdle`** locks identities and vaults after a time without use
  and when the page is put away.
- **docs/SERVING.md**: serving the page that unlocks a vault from its own
  origin, the headers to send, and serving it apart from the app server.
- New error codes, `rolled-back` and `forked`.
- The fixed vectors and the second implementation cover the manifest, the
  checkpoint and a passkey identity.

### Changed

- An identity record's `passphrase` is optional, and `createIdentity`
  takes a passphrase, a passkey, or both.

## [0.1.0] - 2026-12-01

First version. Envelope format 1.

- **Identities.** A P-256 key pair made on the device. The private key is
  stored only sealed, under a passphrase (PBKDF2-SHA-256, 600,000 rounds)
  and under a recovery code. Change the passphrase or replace the recovery
  code with either one.
- **Vaults.** One random 256-bit key, handed to each member as a grant that
  only they can open and that only the named sender could have made. Replace
  the key when a member is removed.
- **Items.** Any JSON value, sealed with AES-256-GCM under a key of its own,
  bound to its vault, epoch, id and version, and padded to hide its exact
  length.
- **Fingerprints** for two people to compare before one trusts the other's
  key.
- Fixed test vectors made by a second implementation, which also opens what
  the library seals.
