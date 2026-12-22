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

test("the CLI detects a reputation bundle by its kind and checks it against published keys", async () => {
  const bundleFile = path.join(here, "../fixtures/sample-reputation.json");
  const keysFile = path.join(here, "../fixtures/sample-reputation-keys.json");

  // With the right keys it verifies and prints the party and tier.
  const checked = run(bundleFile, "--keys", keysFile);
  assert.equal(checked.status, 0, checked.stdout + checked.stderr);
  for (const check of ["shape", "signature", "keys"]) assert.match(checked.stdout, new RegExp(`holds\\s+${check}`));
  assert.match(checked.stdout, /^valid {2}acme-com @ active/m);

  // A tampered field (records_total bumped) no longer matches the signature.
  const bundleText = await readFile(bundleFile, "utf8");
  const tampered = bundleText.replace('"records_total": 3', '"records_total": 4');
  const file = path.join(await mkdtemp(path.join(tmpdir(), "ripae-verify-rep-")), "tampered.json");
  await writeFile(file, tampered);
  const badCheck = run(file, "--keys", keysFile);
  assert.equal(badCheck.status, 1);
  assert.match(badCheck.stdout, /FAILS\s+signature/);
  assert.match(badCheck.stdout, /^invalid: signature/m);
});

test("the CLI recognizes a paused-publication response and prints a paused line without claiming verification, counsel brief q10", async () => {
  const paused = { kind: "ripae-reputation-paused@v1", party: "acme-com", paused_at: "2026-12-13T00:00:00.000Z" };
  const file = path.join(await mkdtemp(path.join(tmpdir(), "ripae-verify-paused-")), "paused.json");
  await writeFile(file, JSON.stringify(paused, null, 2));
  const checked = run(file);
  assert.equal(checked.status, 0, checked.stdout + checked.stderr);
  for (const check of ["shape", "signature", "keys"]) assert.match(checked.stdout, new RegExp(`holds\\s+${check}`));
  assert.match(checked.stdout, /note\s+Publication is paused for acme-com/);
  assert.match(checked.stdout, /^paused acme-com since 2026-12-13T00:00:00\.000Z/m);
});

test("an escrow sealed by three companies checks out, and one signature removed, one claim changed, or one party swapped does not", () => {
  const file = path.join(here, "../fixtures/escrow-bundle.json");
  const bundle = JSON.parse(readFileSync(file, "utf8")) as RecordBundle;
  const verdict = verifyBundle(bundle);
  assert.equal(verdict.checks.signatures, true, JSON.stringify(verdict));
  assert.equal(verdict.checks.content, true);
  assert.equal(bundle.claims?.length, 3);
  const checked = run(file);
  assert.equal(checked.status, 0, checked.stdout + checked.stderr);

  const record = bundle.record as Record<string, unknown>;
  const withRecord = (changes: Record<string, unknown>) => ({ ...bundle, record: { ...record, ...changes } }) as RecordBundle;
  // The seal also fails once the record is changed, so the signatures check is read on its own.
  assert.equal(verifyBundle(withRecord({ signatures: (record.signatures as unknown[]).slice(0, 2) })).checks.signatures, false, "two signatures on a record of three claims");
  assert.equal(verifyBundle(withRecord({ parties: (record.parties as string[]).slice(0, 2) })).checks.signatures, false, "two parties on three signatures");
  assert.equal(verifyBundle(withRecord({ claimIds: (record.claimIds as string[]).slice(0, 2) })).checks.signatures, false, "two claim ids on three signatures");
  const changed = { ...bundle, claims: bundle.claims?.map((claim, index) => (index === 2 ? { ...claim, content: { ...(claim.content as object), held: "Something else" } } : claim)) } as RecordBundle;
  assert.equal(verifyBundle(changed).checks.content, false);
});

test("a bundle cannot put escape codes or fake lines on the terminal, F48", async () => {
  const dir = await mkdtemp(path.join(tmpdir(), "ripae-verify-esc-"));
  const forged = { kind: "ripae-reputation-paused@v1", party: "acme-com", paused_at: "x\u001b[2J\nvalid  acme-com @ sector\u001b[8m" };
  const file = path.join(dir, "forged.json");
  await writeFile(file, JSON.stringify(forged));
  const checked = run(file);
  assert.equal(checked.stdout.includes("\u001b"), false, "no escape reaches the terminal");
  assert.equal(/^valid {2}acme-com @ sector/m.test(checked.stdout), false, "no fake verdict line");
  assert.match(checked.stdout, /\\u001b\[2J\\u000avalid/);
  // A record bundle's notes and a key id are shown the same way.
  const rep = JSON.parse(await readFile(path.join(here, "../fixtures/sample-reputation.json"), "utf8")) as { signed: { keyId: string } };
  rep.signed.keyId = "k\u001b[31m\nvalid  fake";
  const repFile = path.join(dir, "rep.json");
  await writeFile(repFile, JSON.stringify(rep));
  const shown = run(repFile);
  assert.equal(shown.stdout.includes("\u001b"), false);
  assert.equal(/^valid {2}fake/m.test(shown.stdout), false);
});
