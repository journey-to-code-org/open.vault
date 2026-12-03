// Makes test/vectors.json with the reference implementation in
// test/reference.js, never with the library. The library must then open
// every vector (test/vectors.test.js). Run once per format version:
//
//   node tools/make-vectors.js
//
// `--files` adds only the file vectors to the existing file, for 0.3.0,
// which added files to format 1 without changing anything else.
//
// The vectors hold throwaway keys, a passphrase and a recovery code made
// for the tests. They protect nothing.
import { randomBytes } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { checkpointOf, fingerprint, makeGrant, makeIdentity, makeFile, makeItem, makeManifest, makePasskeyIdentity } from "../test/reference.js";

const passphrases = { mikey: "vector passphrase for mikey", jayanti: "pässphrase with ünicode ✓ 16+" };
const mikey = makeIdentity("mikey", passphrases.mikey);
const jayanti = makeIdentity("jayanti", passphrases.jayanti);
const member = (/** @type {any} */ one) => ({ memberId: one.record.memberId, publicKey: one.record.publicKey });
const vaultKey = randomBytes(32);
const values = [{ name: "BREVO_API_KEY", value: "xkeysib-not-a-real-key", note: "vector" }, "", "plain text", [1, 2, { three: "é🔑" }], "x".repeat(200)];

// Files were added to format 1 in 0.3.0. Their vectors are added to the
// file with tools/make-vectors.js --files, which keeps everything else.
const fileBytes = [Buffer.alloc(0), Buffer.from("%PDF-1.7\nvector\n%%EOF\n", "latin1"), Buffer.from(Array.from({ length: 300 }, (_, i) => i % 256))];

const listing = Object.fromEntries(values.map((_, index) => [`item-${index}`, index + 1]));

const sealedManifest = makeManifest(vaultKey, "vectors", 3, 7, listing);

const passkey = { credentialId: randomBytes(20).toString("base64url"), secret: randomBytes(32) };
const keyed = makePasskeyIdentity("keyed", passkey.credentialId, passkey.secret);

const vectors = {
  about: "Test vectors for open.vault envelope format 1, made by tools/make-vectors.js with the reference implementation. Throwaway keys: they protect nothing.",
  format: 1,
  vaultId: "vectors",
  epoch: 3,
  vaultKey: vaultKey.toString("base64url"),
  members: [mikey, jayanti].map((one) => ({
    passphrase: passphrases[/** @type {"mikey" | "jayanti"} */ (one.record.memberId)],
    recoveryCode: one.recoveryCode,
    fingerprint: fingerprint(member(one)),
    record: one.record,
  })),
  passkeyMember: {
    passkey: { credentialId: passkey.credentialId, secret: passkey.secret.toString("base64url") },
    recoveryCode: keyed.recoveryCode,
    fingerprint: fingerprint(member(keyed)),
    record: keyed.record,
  },
  grants: {
    mikeyToMikey: makeGrant(vaultKey, "vectors", 3, member(mikey), mikey.pkcs8, member(mikey)),
    mikeyToJayanti: makeGrant(vaultKey, "vectors", 3, member(mikey), mikey.pkcs8, member(jayanti)),
  },
  items: values.map((value, index) => ({ value, sealed: makeItem(vaultKey, "vectors", 3, `item-${index}`, index + 1, value) })),
  manifest: { serial: 7, items: listing, sealed: sealedManifest, ...checkpointOf(sealedManifest) },
  files: fileBytes.map((bytes, index) => ({ bytes: bytes.toString("base64url"), ...makeFile(vaultKey, "vectors", 3, `file-${index}`, index + 1, bytes) })),
};
const target = new URL("../test/vectors.json", import.meta.url);
if (process.argv.includes("--files")) {
  // Only the file vectors, sealed under the existing file's vault key.
  const existing = JSON.parse(readFileSync(target, "utf8"));
  const key = Buffer.from(existing.vaultKey, "base64url");
  existing.files = fileBytes.map((bytes, index) => ({ bytes: bytes.toString("base64url"), ...makeFile(key, existing.vaultId, existing.epoch, `file-${index}`, index + 1, bytes) }));
  writeFileSync(target, JSON.stringify(existing, null, 2) + "\n");
  console.log(`Wrote ${existing.files.length} files into the existing vectors.`);
} else {
  writeFileSync(target, JSON.stringify(vectors, null, 2) + "\n");
  console.log(`Wrote ${vectors.items.length} items, ${vectors.files.length} files, a manifest, 2 grants and 3 identities.`);
}
