// The same library files, run in a browser: the fixed vectors and a round
// trip. A page, not part of `npm test`, so the package keeps no
// dependencies. See test/browser.html.
import { changePassphrase, checkpointCode, createIdentity, createVault, fingerprint, generatePassphrase, grantAccess, lockWhenIdle, open, openFile, openManifest, openVault, passkeyPrfInput, rekeyVault, rotateVault, seal, sealFile, unlockIdentity, updateManifest } from "../src/index.js";

const out = /** @type {HTMLElement} */ (document.getElementById("out"));
/** @type {string[]} */
const lines = [];
const same = (/** @type {unknown} */ a, /** @type {unknown} */ b) => JSON.stringify(a) === JSON.stringify(b);
/** @param {string} name @param {() => Promise<boolean>} run */
async function check(name, run) {
  let result = "FAILED";
  try {
    result = (await run()) ? "ok" : "FAILED";
  } catch (error) {
    result = `FAILED: ${error instanceof Error ? error.message : String(error)}`;
  }
  lines.push(`${result}  ${name}`);
  out.textContent = lines.join("\n");
}

const vectors = await (await fetch("./vectors.json")).json();

await check("opens the fixed vectors", async () => {
  const [mikey, jayanti] = vectors.members;
  const me = await unlockIdentity(mikey.record, { passphrase: mikey.passphrase });
  const her = await unlockIdentity(jayanti.record, { recoveryCode: jayanti.recoveryCode });
  if ((await fingerprint(me.member)) !== mikey.fingerprint) return false;
  const vault = await openVault({ grant: vectors.grants.mikeyToJayanti, identity: her, trusted: [me.member] });
  for (const { value, sealed } of vectors.items) if (!same(await open(vault, sealed, { id: sealed.id, version: sealed.version }), value)) return false;
  const manifest = await openManifest(vault, vectors.manifest.sealed, { checkpoint: null });
  for (const { value, sealed } of vectors.items) if (!same(await open(vault, sealed, { id: sealed.id, manifest }), value)) return false;
  return manifest.serial === vectors.manifest.serial;
});

await check("an older manifest and an older copy of an item are refused", async () => {
  const passphrase = generatePassphrase();
  const made = await createIdentity({ memberId: "e", passphrase });
  const { vault } = await createVault({ vaultId: "rollback", identity: await unlockIdentity(made.record, { passphrase }) });
  const old = await seal(vault, { id: "s", version: 1, value: "old" });
  const first = await updateManifest(vault, null, { set: { s: 1 } });
  const current = await seal(vault, { id: "s", version: 2, value: "new" });
  const second = await updateManifest(vault, first.manifest, { set: { s: 2 } });
  const checkpoint = JSON.parse(JSON.stringify(second.manifest.checkpoint));
  const refusedManifest = await openManifest(vault, first.sealed, { checkpoint }).then(() => false, (error) => error.code === "rolled-back");
  const manifest = await openManifest(vault, second.sealed, { checkpoint });
  const refusedItem = await open(vault, old, { id: "s", manifest }).then(() => false, (error) => error.code === "rolled-back");
  return refusedManifest && refusedItem && (await open(vault, current, { id: "s", manifest })) === "new" && passphrase.split(" ").length === 6;
});

await check("a passkey identity from the vectors, and one made here", async () => {
  const keyed = vectors.passkeyMember;
  const secret = Uint8Array.from(atob(keyed.passkey.secret.replace(/-/g, "+").replace(/_/g, "/")), (char) => char.charCodeAt(0));
  const theirs = await unlockIdentity(keyed.record, { passkey: { credentialId: keyed.passkey.credentialId, secret } });
  const passkey = { credentialId: "YnJvd3Nlcg", secret: crypto.getRandomValues(new Uint8Array(32)).buffer };
  const made = await createIdentity({ memberId: "f", passkey });
  const refused = await unlockIdentity(made.record, { passkey: { ...passkey, secret: new Uint8Array(32) } }).then(() => false, (error) => error.code === "unlock-failed");
  return theirs.publicKey === keyed.record.publicKey && refused && made.record.passphrase === undefined && (await unlockIdentity(made.record, { passkey })).memberId === "f" && new TextDecoder().decode(passkeyPrfInput()) === "open.vault/identity/passkey/v1";
});

await check("a second manifest under one serial is refused; devices agree on a code; rekey moves everything", async () => {
  const a = await createIdentity({ memberId: "g", passphrase: generatePassphrase() });
  const { vault } = await createVault({ vaultId: "fork", identity: a.identity });
  const item = await seal(vault, { id: "s", version: 1, value: "kept" });
  const base = await updateManifest(vault, null, { set: { s: 1 } });
  const mine = await updateManifest(vault, base.manifest);
  const other = await updateManifest(vault, base.manifest);
  const forked = await openManifest(vault, other.sealed, { checkpoint: mine.manifest.checkpoint }).then(() => false, (error) => error.code === "forked");
  const reopened = await openManifest(vault, mine.sealed, { checkpoint: null });
  const agree = (await checkpointCode(reopened.checkpoint)) === (await checkpointCode(mine.manifest.checkpoint)) && (await checkpointCode(other.manifest.checkpoint)) !== (await checkpointCode(mine.manifest.checkpoint));
  const done = await rekeyVault({ vault, members: [], manifest: mine.manifest, items: [item] });
  const moved = (await open(done.vault, done.items[0], { id: "s", manifest: done.manifest })) === "kept" && done.vault.epoch === 2 && same(done.exposed, ["s"]);
  const guard = lockWhenIdle({ lock: [done.vault], afterMs: 60000 });
  guard.lockNow();
  return forked && agree && moved && done.vault.locked && !guard.active;
});

await check("two people share a vault, then one is removed", async () => {
  const a = await createIdentity({ memberId: "a", passphrase: "a browser passphrase, long" });
  const b = await createIdentity({ memberId: "b", passphrase: "another browser passphrase" });
  const { vault } = await createVault({ vaultId: "browser", identity: a.identity });
  const sealed = await seal(vault, { id: "s", version: 1, value: { name: "KEY", value: "secret ✓" } });
  const theirs = await openVault({ grant: await grantAccess({ vault, to: b.identity.member }), identity: b.identity, trusted: [a.identity.member] });
  if (!same(await open(theirs, sealed, { id: "s" }), { name: "KEY", value: "secret ✓" })) return false;
  const next = await rotateVault({ vault, members: [] });
  const moved = await seal(next.vault, { id: "s", version: 2, value: "after" });
  return open(theirs, moved, { id: "s" }).then(() => false, (error) => error.code === "wrong-epoch");
});

await check("a 5 MB file seals and opens, and a changed byte is refused", async () => {
  const a = await createIdentity({ memberId: "f", passphrase: "a passphrase for files here" });
  const { vault } = await createVault({ vaultId: "files", identity: a.identity });
  const bytes = crypto.getRandomValues(new Uint8Array(65536));
  const big = new Uint8Array(5 * 1024 * 1024);
  for (let at = 0; at < big.length; at += bytes.length) big.set(bytes, at);
  const { sealed, body } = await sealFile(vault, { id: "f", version: 1, bytes: big });
  const opened = await openFile(vault, sealed, body, { id: "f" });
  if (opened.length !== big.length || opened.some((byte, i) => byte !== big[i])) return false;
  body[100] ^= 1;
  return openFile(vault, sealed, body, { id: "f" }).then(() => false, (error) => error.code === "open-failed");
});

await check("a wrong passphrase is refused; a changed one works", async () => {
  const made = await createIdentity({ memberId: "c", passphrase: "the first passphrase here" });
  const refused = await unlockIdentity(made.record, { passphrase: "not the first passphrase" }).then(() => false, (error) => error.code === "unlock-failed");
  const changed = await changePassphrase(made.record, { recoveryCode: made.recoveryCode }, "the second passphrase here");
  return refused && (await unlockIdentity(changed, { passphrase: "the second passphrase here" })).memberId === "c";
});

await check("unlocked keys can't be read out of the page", async () => {
  const made = await createIdentity({ memberId: "d", passphrase: "nothing to see in the page" });
  return same(Object.keys(made.identity).sort(), ["memberId", "publicKey"]) && same(JSON.parse(JSON.stringify(made.identity)), made.identity.member);
});

lines.push(lines.every((line) => line.startsWith("ok")) ? "ALL OK" : "SOMETHING FAILED");
out.textContent = lines.join("\n");
document.title = lines[lines.length - 1] ?? "";
