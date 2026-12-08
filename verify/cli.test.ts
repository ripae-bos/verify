import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { mkdtemp, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { verifyBundle, type RecordBundle } from "./index.ts";

const here = path.dirname(fileURLToPath(import.meta.url));
const cli = path.join(here, "cli.ts");
const bundleFile = path.join(here, "../fixtures/sample-bundle.json");
const keysFile = path.join(here, "../fixtures/sample-keys.json");
const run = (...args: string[]) => spawnSync(process.execPath, [cli, ...args], { encoding: "utf8" });

test("a sealed sample record checks out on all seven checks, against the keys it was sealed with", () => {
  const checked = run(bundleFile, "--keys", keysFile);
  assert.equal(checked.status, 0, checked.stdout + checked.stderr);
  for (const check of ["entry", "seal", "signatures", "content", "inclusion", "checkpoint", "keys"]) assert.match(checked.stdout, new RegExp(`holds\\s+${check}`));
  assert.match(checked.stdout, /^valid {2}confirm-record:sha256:/m);
});

test("a record whose agreed terms were changed does not check out", async () => {
  const bundle = JSON.parse(await readFile(bundleFile, "utf8")) as RecordBundle;
  const tampered = JSON.parse(JSON.stringify(bundle).replace('"value":"40.00"', '"value":"4000.00"')) as RecordBundle;
  assert.notDeepEqual(tampered, bundle, "the sample states a total of 40.00");
  assert.equal(verifyBundle(bundle).valid, true);
  assert.equal(verifyBundle(tampered).valid, false);
  const file = path.join(await mkdtemp(path.join(tmpdir(), "ripae-verify-")), "tampered.json");
  await writeFile(file, JSON.stringify(tampered));
  const checked = run(file);
  assert.equal(checked.status, 1);
  assert.match(checked.stdout, /^invalid/m);
});

test("keys other than the ones that sealed the record fail the keys check", () => {
  const bundle = JSON.parse(readFileSync(bundleFile, "utf8")) as RecordBundle;
  assert.equal(verifyBundle(bundle, { pinnedKeys: ["MCowBQYDK2VwAyEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="] }).failed, "keys");
});

test("a missing file or an unknown flag prints the usage", () => {
  assert.equal(run().status, 2);
  const unknown = run(bundleFile, "--nope", "x");
  assert.equal(unknown.status, 2);
  assert.match(unknown.stderr, /usage: npx @ripae\/verify/);
});
