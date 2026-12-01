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
| Grant | `open.vault/grant/v1` | two ECDH results, joined | vault id, epoch, sender id, sender key, recipient id, recipient key, one-time key |
| Item | `open.vault/item/v1` | vault key | vault id, epoch, item id, version |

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

## What this protects against

- **A server, or anyone with its database or backups, reading** secrets,
  names or anything else inside an item.
- **A server changing** an item, or passing one record off as another, or
  as another version, epoch or vault.
- **A server planting** an item or a vault key of its own.
- **A server swapping a member's public key**, once fingerprints have been
  compared.
- **A server weakening** a stored identity record so the passphrase is
  easier to guess.
- **A stolen sign-in session.** The vault needs the passphrase as well.

## What this does not protect against

- **Script running in the page.** The page that uses the library holds
  unlocked keys. Cross-site scripting, a hostile browser extension or a
  compromised dependency can use them: seal, open and grant access to an
  attacker's key. Keys can't be exported, but they can be used.
- **The server that serves the page.** If the same server sends the
  JavaScript, it can send JavaScript that captures the passphrase. This
  library protects stored data and everything that reads it; it does not
  make a taken-over web server safe.
- **A weak passphrase.** PBKDF2 is not memory-hard, and Web Crypto offers
  nothing that is. Anyone with a copy of an identity record can guess
  passphrases offline, at 600,000 SHA-256 rounds a guess. A long passphrase
  is the defence.
- **Rollback, unless the app remembers.** The server can return an older
  genuine item, or an older genuine grant. The library refuses them only
  when told the version or epoch to expect.
- **Withholding.** The server can refuse to return anything, or delete it.
- **A removed member's memory.** They saw what they saw. After a rotation,
  old items stay readable to them until the app has re-sealed and deleted
  them.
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
