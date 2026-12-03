# Design

Envelope format 1. This page says exactly what the library does, so it can
be checked against the code and against a second implementation
(`test/reference.js`).

**Status:** not independently audited. Every primitive comes from Web
Crypto. The composition below is this project's own and is what a review
should look at.

## The rule

No cryptographic primitive is written here. The library calls Web Crypto
for random bytes, PBKDF2, HKDF, ECDH, AES-GCM and SHA-256, and does nothing
else with key material except pass it between those calls.

## What it is for

A few people who trust each other share secrets through a server they
would rather not trust with them. The server stores everything the library
produces. It should learn nothing from it, and should not be able to change
it or add to it without a member's device refusing the result.

## Primitives

| Job | Primitive | Parameters |
| --- | --- | --- |
| Random bytes | `crypto.getRandomValues` | |
| Key pair | ECDH | P-256 |
| Passphrase to key | PBKDF2 | SHA-256, 600,000 rounds, 16-byte salt, 256-bit output |
| Key separation | HKDF | SHA-256, 32-byte salt, 256-bit output |
| Sealing | AES-GCM | 256-bit key, 96-bit nonce, 128-bit tag |
| Fingerprint | SHA-256 | first 100 bits |

## Encodings

- **Bytes in envelopes** are base64url with no padding. Only the canonical
  spelling is accepted, so an envelope has one form.
- **Context**, the list of strings bound into a box, is encoded as a 4-byte
  big-endian count, then for each string a 4-byte big-endian byte length and
  its UTF-8 bytes. No two different lists encode to the same bytes.
- **Public keys** are the 65-byte uncompressed point.
- **Ids** (member, vault, item) are 1 to 128 of `A-Z a-z 0-9 . _ : -`.
- **Recovery codes and fingerprints** use Crockford base32
  (`0123456789ABCDEFGHJKMNPQRSTVWXYZ`).

## The box

Everything sealed uses one construction.

```text
record key = HKDF-SHA-256(secret, salt, info = purpose)
ciphertext = AES-256-GCM(record key, nonce, plaintext,
                         additional data = context([purpose, ...bound]))
box        = { salt, nonce, ct }      ct includes the 16-byte tag
```

`salt` is 32 fresh random bytes and `nonce` 12 fresh random bytes, per box.
Because each box gets its own key, no key seals two messages. `purpose` is a
fixed string for each kind of box, so a secret used for one job can't open
another's box. `bound` is not stored in the box: whoever opens it must
supply the same strings, or it does not open.

| Box | Purpose | Secret | Bound |
| --- | --- | --- | --- |
| Private key, by passphrase | `open.vault/identity/passphrase/v1` | PBKDF2 output | member id, public key |
| Private key, by recovery code | `open.vault/identity/recovery/v1` | the code's 32 bytes | member id, public key |
| Private key, by passkey | `open.vault/identity/passkey/v1` | the passkey's 32 bytes | member id, public key, credential id |
| Grant | `open.vault/grant/v1` | two ECDH results, joined | vault id, epoch, sender id, sender key, recipient id, recipient key, one-time key |
| Item | `open.vault/item/v1` | vault key | vault id, epoch, item id, version |
| Manifest | `open.vault/manifest/v1` | vault key | vault id, epoch, serial |
| File | `open.vault/file/v1` | vault key | vault id, epoch, file id, version |

## Identity

`createIdentity` makes a P-256 key pair and exports the private key as
PKCS #8, once, to seal it twice:

- **By passphrase.** The passphrase is normalised to NFKC and must be 16 to
  1,024 characters. `PBKDF2-SHA-256(passphrase, kdfSalt, 600,000)` gives 32
  bytes, which are the secret for the box.
- **By recovery code.** 32 random bytes, shown once as 52 base32 characters
  in groups of four. They are the secret for the box directly.

The PKCS #8 bytes are overwritten after use and the private key is imported
again as a key that cannot be exported.

The record holds the member id, the public key and the two boxes. Both
boxes bind the member id and the public key, so a server that changes
either makes the record unopenable. The record's `iterations` must be from
600,000 to 10,000,000: a record can't ask for fewer rounds, and can't ask
for enough to hang the page.

There is always a recovery box. It can be replaced, not removed.

**Passkeys.** A record may also hold up to 16 passkey boxes, and may then
have no passphrase box. The secret for a passkey box is the 32 bytes the
passkey's authenticator answers with through the WebAuthn PRF extension
when asked with the fixed input `open.vault/identity/passkey/v1` (as UTF-8
bytes). The library does not call WebAuthn: the app does, and passes the
bytes in. They are random to anyone without the authenticator, so they are
used as the box's secret directly, as a recovery code's bytes are, with no
stretching. Each box binds its credential id as well, so a box can't be
relabelled as another passkey's.

A record with a passkey box and no passphrase box holds nothing that can be
guessed. Taking the passphrase box out of a record that had one helps only
against copies made afterwards: the private key is unchanged, and an
earlier copy of the record still opens it with the old passphrase.

**Generated passphrases.** `generatePassphrase` picks words from the 2,048
of the BIP-39 English list. `crypto.getRandomValues` fills one 16-bit value
per word and the low 11 bits choose the word; 2,048 is 2^11, so every word
is equally likely. Six words, the fewest it will make, are one of 2^66
passphrases, about 7 x 10^19, and each guess at one costs an attacker
600,000 rounds of PBKDF2. The test suite checks the list against the
SHA-256 of the published file.

## Fingerprint

```text
SHA-256(context(["open.vault/fingerprint/v1", member id, public key]))
```

The first 100 bits, as 20 base32 characters in four groups. It covers the
member id as well as the key.

## Vault and grant

A vault key is 32 random bytes. It reaches a member only inside a grant.

```text
one-time pair  = a fresh P-256 key pair, used for this grant only
shared 1       = ECDH(one-time private, recipient public)
shared 2       = ECDH(sender private,   recipient public)
secret         = shared 1 || shared 2
box            = seal(secret, "open.vault/grant/v1", bound, vault key)
```

The recipient computes the same two values with their own private key, the
one-time public key from the grant, and the sender's public key.

- `shared 1` means a grant can't be opened by someone who later learns only
  the sender's private key.
- `shared 2` means only the holder of the sender's private key, or of the
  recipient's, could have made the grant. This matters because anyone,
  including the server, can seal something to a public key. Without it the
  server could hand a member a vault key of its own and read whatever that
  member then sealed.

`openVault` refuses a grant unless it is addressed to the opening identity
and its sender is that identity itself or is listed in `trusted`. The
sender's key in `trusted` is one the person checked by fingerprint.

The vault key's bytes exist in memory only while a grant is being opened or
made. An open vault holds the key in a form that can derive record keys and
nothing else, and it keeps its own grant so it can make grants for others.

**Epochs.** `rotateVault` makes a new random key at the next epoch and a
grant of it for each member who stays. Items name their epoch and open only
in a vault of that epoch.

## Item

The value is `JSON.stringify`'d, at most 262,144 bytes of UTF-8. It is
padded before sealing: a 4-byte big-endian length, the bytes, then zeros up
to the next multiple of 64. On opening, the length and the zero padding are
checked.

## File

For bytes too big to be an item: a PDF, a scan, a spreadsheet, up to
67,108,864 bytes (64 MiB). The bytes are padded as an item's are, a 4-byte
big-endian length, the bytes, then zeros up to the next multiple of 64,
and sealed as one box. The box is kept in two parts so the body need not
become text:

```text
envelope = { v: 1, type: "file", vaultId, epoch, id, version, salt, nonce, size }
body     = the ciphertext, with its 16-byte tag, as bytes; size is its length
```

A file binds the same things as an item, under its own purpose, so a file
can't be opened as an item or the other way round, even with the same id
and version. A body is checked against the envelope's `size` before any
key touches it. The envelope says how long the file is to the nearest 64
bytes and nothing else: a file's name and type belong in an item of their
own. Manifests list files by id and version as they list items, and
`rekeyVault` takes them and seals them again.

## Manifest and checkpoint

A sealed item is genuine wherever and whenever it is served. Nothing in it
says it is still the current copy, or that the item still exists. The
manifest says so.

```text
plaintext = {"items":{"<item id>":<version>,...}}   padded as an item is
manifest  = seal(vault key, "open.vault/manifest/v1",
                 bound = [vault id, epoch, serial], plaintext)
```

There is one manifest per vault. It lists every item id the vault holds and
that item's current version. `serial` starts at 1 and each change to the
vault makes a new manifest with the next serial: `updateManifest` takes the
opened manifest it follows and will not make one whose listing goes
backwards. Under the same vault key an item's version must go up when it is
set again, because two values with one id and version would both open
against the same manifest. Under a new key, after a rotation, the version
may stay the same: the epoch already tells the two copies apart.

A **checkpoint** is `{ vault id, epoch, serial, digest }` from the last
manifest a device opened, where

```text
digest = SHA-256(context(["open.vault/checkpoint/v1", vault id, epoch,
                          serial, salt, nonce, ct]))
```

names the one sealed manifest: each is sealed with a fresh salt and nonce,
so two made separately never share a digest, even with the same listing.
The checkpoint is not sealed and not secret. The device keeps it, and:

- `openVault` refuses a grant whose epoch is lower than the checkpoint's.
- `openManifest` refuses a manifest that is behind the checkpoint: a lower
  epoch, or the same epoch and a lower serial. It must be told the
  checkpoint, or told there is none; it has no default.
- `openManifest` refuses a manifest with the checkpoint's epoch and serial
  and a different digest, as `forked`: a second manifest under a serial
  this device has already seen.
- `open`, given the opened manifest, refuses an item the manifest doesn't
  list, and one whose version is not the listed version.

So a device that has seen manifest n opens only state n or later, and
within a manifest an item opens only at its listed version. A deleted item
is not listed, so its old copy no longer opens. The listing also says what
the server should have returned, so the app can tell when an item was
withheld.

Anyone holding the vault key can make a manifest, as they can an item. A
removed member can make them only under the old key, and a device whose
checkpoint has reached the new epoch refuses those.

Two members who change the vault at the same time both make serial n + 1.
The library can't settle that; the server must store a manifest only if its
serial is one more than the one it holds, and the member who loses must
open the winner's manifest and make their change again on top of it. A
device saves a checkpoint only for a manifest the server has stored.

**Comparing devices.** A checkpoint orders what one device has seen. To
compare two, `checkpointCode` gives

```text
SHA-256(context(["open.vault/checkpoint-code/v1", vault id, epoch, serial, digest]))
```

as its first 100 bits in 20 base32 characters. Two people whose devices
show the same serial read the codes to each other. The same code means
both devices hold the same manifest, and so the same listing. It is the
check for a new device, which has no checkpoint of its own.

**Replacing the key.** `rekeyVault` does a rotation in one call: it opens
every item against the manifest, makes the vault key for the next epoch
and its grants, seals each item again at the version it had, and makes the
next manifest under the new key. It needs exactly the items the manifest
lists and does nothing if one is missing or doesn't open, so no item is
left under the old key by an oversight. It answers the ids the old key
could open, for the app to tell people what to change at its source.

## What this protects against

- **A server, or anyone with its database or backups, reading** secrets,
  names or anything else inside an item.
- **A server changing** an item, or passing one record off as another, or
  as another version, epoch or vault.
- **A server rolling back**: serving an older copy of an item, an older
  manifest or an older grant, leaving an item out unnoticed, or bringing
  back a deleted one. This holds for a device that has stored a checkpoint
  and for an app that opens items against the manifest.
- **A server planting** an item or a vault key of its own.
- **A server swapping a member's public key**, once fingerprints have been
  compared.
- **A server weakening** a stored identity record so the passphrase is
  easier to guess.
- **A stolen sign-in session.** The vault needs the passphrase or the
  passkey as well.
- **Guessing at a stolen identity record**, when the identity was made with
  a passkey and no passphrase, or with a generated passphrase.

## What this does not protect against

- **Script running in the page.** The page that uses the library holds
  unlocked keys. Cross-site scripting, a hostile browser extension or a
  compromised dependency can use them: seal, open and grant access to an
  attacker's key. Keys can't be exported, but they can be used.
  `lockWhenIdle` shortens the time they are there to be used, and
  [SERVING.md](SERVING.md) says how to serve the page so that less script
  can get in. Neither closes it.
- **The server that serves the page.** If the same server sends the
  JavaScript, it can send JavaScript that captures the passphrase. This
  library protects stored data and everything that reads it; it does not
  make a taken-over web server safe. [SERVING.md](SERVING.md) covers
  serving the page from somewhere else, which moves this trust without
  ending it.
- **A passphrase someone thought up.** PBKDF2 is not memory-hard, and it
  is the only passphrase function Web Crypto offers everywhere this library
  runs. Anyone with a copy of
  an identity record can guess passphrases offline, at 600,000 SHA-256
  rounds a guess. A passphrase from `generatePassphrase` is out of reach of
  that; one a person chose is only as strong as it is long and unusual, and
  the library can't tell the difference beyond its length. An identity
  made with a passkey and no passphrase has no such box to guess at.
- **Rollback on a device with no checkpoint.** A device that has never
  opened the vault, or has lost its storage, takes the first manifest it is
  given, however old, until someone compares its checkpoint code with
  another device's. So does an app that doesn't use the manifest: the
  library then refuses old copies only when told the version or epoch to
  expect.
- **A device that hasn't seen a rotation yet.** Until a device opens a
  manifest under the new key, its checkpoint still names the old epoch, and
  a server working with a removed member could keep serving it state made
  under the old key.
- **Different members shown different histories, until they compare.** If
  two members both make serial n, the server can keep both and show each
  member their own. Each device refuses the other's from then on, but
  neither knows the other exists until two people compare checkpoint
  codes, or a member is shown both.
- **Withholding.** The server can refuse to return anything, or delete it.
- **A removed member's memory.** They saw what they saw. After a rotation,
  old items stay readable to them until the app has deleted them, and
  every secret in the vault at the time should be changed at its source.
  `rekeyVault` lists them.
- **A member who goes wrong.** Any member can read everything in the vault,
  seal new values, and grant access to anyone.
- **A stolen private key.** Whoever holds a member's private key can also
  make grants that appear to come from anyone else, addressed to that
  member. This is a known property of authenticating with key agreement
  instead of signatures.
- **Traffic analysis.** The server sees who the members are, how many items
  there are, when they change, and their sizes to the nearest 64 bytes.
- **Memory.** Wiping buffers is best effort in JavaScript. Strings such as
  the passphrase can't be wiped at all.
- **Quantum computers.** P-256 is not post-quantum.

## Where it came from

The passphrase handling, the recipient-bound wrapping, per-record keys with
bound context, fingerprints and the rule that recovery is never removed
follow [Kin](https://github.com/mnichols08/kin-app)'s
`docs/CRYPTOGRAPHY.md`. Kin signs with a separate key; open.vault
authenticates grants with a second key agreement instead, so an identity is
one key pair.
