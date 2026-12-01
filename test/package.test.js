// Promises the README makes about the package itself.
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { test } from "node:test";
import * as library from "../src/index.js";

const root = new URL("../", import.meta.url);
const read = (/** @type {string} */ path) => readFileSync(new URL(path, root), "utf8");

test("no dependencies of any kind", () => {
  const pack = JSON.parse(read("package.json"));
  for (const kind of ["dependencies", "devDependencies", "peerDependencies", "optionalDependencies", "bundledDependencies"]) assert.equal(pack[kind], undefined, kind);
});

test("the library imports only its own files, and reaches for nothing but Web Crypto", () => {
  for (const file of readdirSync(new URL("src/", root))) {
    const source = read(`src/${file}`);
    for (const [, from] of source.matchAll(/^(?:import|export)\s[^;\n]*?\sfrom\s+["']([^"']+)["']/gm)) assert.match(/** @type {string} */ (from), /^\.\/[a-z]+\.js$/, `${file} imports ${from}`);
    // Comments may mention these; code may not.
    const code = source.split("\n").filter((line) => !/^\s*(\*|\/\/|\/\*)/.test(line)).join("\n");
    for (const banned of ["Math.random", "eval(", "new Function", "localStorage", "sessionStorage", "indexedDB", "fetch(", "XMLHttpRequest", "console.", "node:", "require(", "import("]) {
      assert.ok(!code.includes(banned), `${file} uses ${banned}`);
    }
  }
});

test("every exported name has a type, and the reverse", () => {
  const types = read("index.d.ts");
  const typed = new Set([...types.matchAll(/^export (?:declare )?(?:function|const|class) (\w+)/gm)].map((match) => match[1]));
  assert.deepEqual([...typed].sort(), Object.keys(library).sort());
});

test("the README says it is not audited", () => {
  assert.match(read("README.md").slice(0, 1200), /not been independently audited/i);
});
