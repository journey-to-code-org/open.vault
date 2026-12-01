# Changelog

All notable changes to open.vault are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow
[Semantic Versioning](https://semver.org/). The envelope format has its own
version number, in every envelope's `v`.

## [Unreleased]

Envelope format 1 gains one envelope type, the manifest. Everything written
by 0.1.0 still opens.

### Added

- **Manifests and checkpoints**, against rollback. `updateManifest` seals a
  list of every item in the vault and its current version, with a serial
  that goes up on every change. `openManifest` refuses one older than the
  checkpoint a device stored, and `open` takes the opened manifest and
  refuses an older copy of an item, a removed item, or one never listed.
  `openVault` takes the checkpoint too, in place of `atLeastEpoch`.
- **`generatePassphrase`** makes a passphrase of six or more random words
  from the BIP-39 English list.
- A new error code, `rolled-back`.
- The fixed vectors and the second implementation cover the manifest.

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
