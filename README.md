# open.vault

Share secrets between a few people so that the server storing them holds
only ciphertext.

> **open.vault has not been independently audited.** It uses only standard
> primitives from the browser's Web Crypto, but the way they are put
> together is this project's own. Read [the design](docs/DESIGN.md) and
> [what it does not protect against](docs/DESIGN.md#what-this-does-not-protect-against)
> before you trust it with anything that matters.

- **The server can't read it.** Each person's keys are made and unlocked on
  their own device. What you store is sealed.
- **The server can't fake it.** A value, or a vault key, that didn't come
  from a member is refused.
- **No dependencies.** Plain JavaScript modules on Web Crypto. Nothing to
  install and nothing to build. Runs unchanged in browsers and in Node 22
  or later.
- **No storage, no network, no UI.** It takes and returns plain JSON. Where
  that goes is up to your app.

## Install

Not on npm yet. Install from GitHub, pinned to a commit:

```sh
npm install github:journey-to-code-org/open.vault#<commit>
```

## How it fits together

- An **identity** is one person's key pair. Its private half is stored only
  sealed: under their passphrase, and under a recovery code they print.
- A **vault** has one key. Each member gets it as a **grant**, sealed so
  only they can open it.
- An **item** is any JSON value sealed under the vault key.
- A **fingerprint** is a short code two people compare, once, so each knows
  the other's key is really theirs.

## Use

```js
import { createIdentity, unlockIdentity, fingerprint, createVault, openVault, grantAccess, seal, open } from "open.vault";

// Each person, once, on their own device.
const mikey = await createIdentity({ memberId: "mikey", passphrase: "six or more unrelated words here" });
// Store mikey.record on the server. Show mikey.recoveryCode once, to print.

// Later, on any device: fetch the record and unlock it.
const me = await unlockIdentity(record, { passphrase });

// Make a vault. Store the grant.
const { vault, grant } = await createVault({ vaultId: "potomac", identity: me });

// Seal a value. Store what comes back.
const sealed = await seal(vault, { id: "secret-1", version: 1, value: { name: "API_KEY", value: "…" } });

// Open it again.
const value = await open(vault, sealed, { id: "secret-1" });
```

### Letting a second person in

```js
// Both people compare these two codes, in person or by voice. Do not skip this.
await fingerprint(me.member);      // "7K2QD-…"
await fingerprint(jayanti);        // jayanti = { memberId, publicKey } from her stored record

// Mikey makes a grant for her. Store it.
const forHer = await grantAccess({ vault, to: jayanti });

// Jayanti opens the vault, naming Mikey as someone whose key she has checked.
const hers = await openVault({ grant: forHer, identity: her, trusted: [mikeyMember] });
```

### Removing someone

```js
// Everyone who stays, other than you. Store the new grants in place of the old.
const { vault: next, grants } = await rotateVault({ vault, members: [jayanti] });

// Then, for every item: open with the old vault, seal with the new, replace.
const moved = await seal(next, { id: "secret-1", version: 2, value: await open(vault, sealed, { id: "secret-1" }) });
```

The removed person already saw every value they had access to. Change those
keys and passwords at their source as well.

### Passphrases and recovery

```js
const record2 = await changePassphrase(record, { passphrase: old }, next);
const record3 = await changePassphrase(record, { recoveryCode }, next); // forgot it
const { record: record4, recoveryCode: code2 } = await replaceRecoveryCode(record, { passphrase });
```

A passphrase must be at least 16 characters. Use several unrelated words:
the passphrase is the weakest part of the design, and a short one can be
guessed by anyone who gets a copy of the stored record.

If the passphrase and the recovery code are both lost, the identity is
gone. If every member's are lost, so is the vault. Nobody can reset it.

## What your app must do

The library can't do these for you, and the protection depends on them.

1. **Compare fingerprints** before adding someone to `trusted` or granting
   them access.
2. **Remember the newest epoch** each device has seen for a vault, and pass
   it as `atLeastEpoch`. Otherwise a server can hand back an old grant after
   the key was replaced.
3. **Drop removed members from `trusted`.**
4. **Pass `version` to `open`** when you know which version you last saw, so
   an older copy of a value can't be served in its place.
5. **Serve the page that runs this with a strict content security policy**:
   no inline scripts and no scripts from other sites. Script running in the
   page can use the unlocked keys.
6. **Lock** identities and vaults (`.lock()`) when the person steps away.

## Errors

Everything the library refuses is a `VaultError` with a `code`:
`invalid-argument`, `malformed`, `unsupported`, `too-large`,
`passphrase-too-short`, `unlock-failed`, `open-failed`, `not-for-you`,
`untrusted-sender`, `wrong-vault`, `wrong-epoch`, `wrong-record`, `locked`.

`unlock-failed` and `open-failed` never say why. A wrong passphrase, a
changed byte and a swapped record all look the same.

## Tests

```sh
npm test
```

No install step. The tests include a second implementation of the format,
written with `node:crypto` and sharing no code with the library. It makes
the fixed vectors in `test/vectors.json`, and it opens what the library
seals.

To run in a browser, serve the repository over `http://localhost` and open
`test/browser.html`.

## License

MIT. See [LICENSE](LICENSE).

The design borrows from [Kin](https://github.com/mnichols08/kin-app)'s
account vault and pairing.
