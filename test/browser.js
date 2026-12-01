// The same library files, run in a browser: the fixed vectors and a round
// trip. A page, not part of `npm test`, so the package keeps no
// dependencies. See test/browser.html.
import { changePassphrase, createIdentity, createVault, fingerprint, generatePassphrase, grantAccess, open, openManifest, openVault, rotateVault, seal, unlockIdentity, updateManifest } from "../src/index.js";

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
