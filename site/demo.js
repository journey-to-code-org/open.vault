// The landing page's demo. It uses the library exactly as an app would; the
// Pages workflow copies src/ to lib/ beside this file.
import { createIdentity, createVault, seal, open, VaultError } from "./lib/index.js";

const ITEM_ID = "secret-1";

const form = /** @type {HTMLFormElement} */ (document.getElementById("seal-form"));
const nameField = /** @type {HTMLInputElement} */ (document.getElementById("secret-name"));
const valueField = /** @type {HTMLInputElement} */ (document.getElementById("secret-value"));
const stored = /** @type {HTMLTextAreaElement} */ (document.getElementById("stored"));
const sealButton = /** @type {HTMLButtonElement} */ (document.getElementById("seal-button"));
const openButton = /** @type {HTMLButtonElement} */ (document.getElementById("open-button"));
const tamperButton = /** @type {HTMLButtonElement} */ (document.getElementById("tamper-button"));
const result = /** @type {HTMLElement} */ (document.getElementById("result"));

/** @type {Promise<import("../index.d.ts").Vault> | undefined} */
let vaultPromise;
let version = 0;

/** A throwaway identity and vault for this tab. The passphrase is random and never shown. */
function demoVault() {
  vaultPromise ??= (async () => {
    const random = crypto.getRandomValues(new Uint8Array(24));
    const passphrase = Array.from(random, (byte) => byte.toString(16).padStart(2, "0")).join("");
    const { identity } = await createIdentity({ memberId: "you", passphrase });
    const { vault } = await createVault({ vaultId: "demo", identity });
    return vault;
  })();
  return vaultPromise;
}

/** @param {string} text @param {"" | "opened" | "refused"} [kind] */
function say(text, kind = "") {
  result.textContent = text;
  result.dataset.kind = kind;
}

async function sealNow() {
  sealButton.disabled = true;
  try {
    if (!vaultPromise) say("Making a throwaway key…");
    const vault = await demoVault();
    version += 1;
    const sealed = await seal(vault, { id: ITEM_ID, version, value: { name: nameField.value, value: valueField.value } });
    stored.value = JSON.stringify(sealed, null, 2);
    say("Sealed. This is all the server would ever hold.");
    openButton.disabled = false;
    tamperButton.disabled = false;
  } catch (error) {
    say(error instanceof VaultError ? `The library refused that (${error.code}).` : "This browser can't run the demo. It needs Web Crypto on a secure page.", "refused");
  } finally {
    sealButton.disabled = false;
  }
}

async function openNow() {
  let envelope;
  try {
    envelope = JSON.parse(stored.value);
  } catch {
    say("The stored copy is no longer valid JSON, so there is nothing to open.", "refused");
    return;
  }
  try {
    const value = /** @type {{ name: string, value: string }} */ (await open(await demoVault(), envelope, { id: ITEM_ID }));
    say(`Opened: ${value.name} = ${value.value}`, "opened");
  } catch (error) {
    if (!(error instanceof VaultError)) throw error;
    say(
      error.code === "open-failed"
        ? "Refused (open-failed). The library never says why: a changed byte, a wrong key and a swapped record all look the same."
        : `Refused (${error.code}). ${error.message}`,
      "refused",
    );
  }
}

/** Changes one character in the middle of the ciphertext, as a server holding it could. */
function tamper() {
  let envelope;
  try {
    envelope = JSON.parse(stored.value);
  } catch {
    envelope = undefined;
  }
  if (!envelope || typeof envelope.ct !== "string" || envelope.ct.length < 4) {
    say("There is no ciphertext left in the stored copy to change. Seal a value first.", "refused");
    return;
  }
  const at = Math.floor(envelope.ct.length / 2);
  const swap = envelope.ct[at] === "A" ? "B" : "A";
  envelope.ct = envelope.ct.slice(0, at) + swap + envelope.ct.slice(at + 1);
  stored.value = JSON.stringify(envelope, null, 2);
  say(`Changed character ${at + 1} of the ciphertext to “${swap}”. Now try to open it.`);
}

form.addEventListener("submit", (event) => {
  event.preventDefault();
  void sealNow();
});
openButton.addEventListener("click", () => void openNow());
tamperButton.addEventListener("click", tamper);

// Show real ciphertext straight away.
void sealNow();
