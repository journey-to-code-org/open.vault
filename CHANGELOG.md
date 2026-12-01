# Changelog

All notable changes to open.vault are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow
[Semantic Versioning](https://semver.org/). The envelope format has its own
version number, in every envelope's `v`.

## [Unreleased]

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
