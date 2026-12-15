#!/usr/bin/env node

/**
 * Checks a Ripae record or reputation bundle offline: `npx @ripae/verify bundle.json`.
 * With --keys it also pins Ripae's published keys. The reputation bundle needs --keys to carry a signature
 * key, because, unlike a record bundle, the reputation bundle does not embed keys.
 */
import { readFile } from "node:fs/promises";
import {
  verifyBundle,
  verifyDisclosure,
  verifyReputation,
  type BundleKey,
  type Disclosure,
  type RecordBundle,
  type ReputationBundle,
  type ReputationPausedBundle,
} from "./index.ts";

const [file, ...rest] = process.argv.slice(2);
const options = new Map<string, string>();
for (let index = 0; index < rest.length; index += 2) options.set(rest[index] ?? "", rest[index + 1] ?? "");
const known = [...options.keys()].every((flag) => flag === "--keys" || flag === "--disclose") && [...options.values()].every(Boolean);
if (!file || !known) {
  console.error("usage: npx @ripae/verify <bundle.json> [--keys <keys.json path or URL>] [--disclose <disclosure.json with path, value, salt>]");
  process.exit(2);
}

const parsed = JSON.parse(await readFile(file, "utf8")) as { kind?: unknown };
const keysAt = options.get("--keys");

if (parsed.kind === "ripae-reputation@v1" || parsed.kind === "ripae-reputation@v2" || parsed.kind === "ripae-reputation-paused@v1") {
  const loaded = keysAt ? await loadKeys(keysAt) : { keys: [], publicKeys: [] };
  const verdict = verifyReputation(parsed, loaded.keys, loaded.publicKeys.length > 0 ? { pinnedKeys: loaded.publicKeys } : {});
  for (const [check, held] of Object.entries(verdict.checks)) console.log(`${held ? "holds " : "FAILS "} ${check}`);
  for (const note of verdict.notes) console.log(`note   ${note}`);
  if (verdict.paused) {
    const paused = parsed as ReputationPausedBundle;
    console.log(verdict.valid ? `paused ${paused.party} since ${paused.paused_at}` : `invalid: ${verdict.failed ?? "unknown"}`);
  } else {
    const bundle = parsed as ReputationBundle;
    console.log(verdict.valid ? `valid  ${bundle.party} @ ${bundle.tier ?? "no tier"} (${parsed.kind === "ripae-reputation@v2" ? "v2, with attestation counts" : "v1"})` : `invalid: ${verdict.failed ?? "unknown"}`);
  }
  process.exit(verdict.valid ? 0 : 1);
}

const bundle = parsed as RecordBundle;
const pinnedKeys = keysAt ? (await loadKeys(keysAt)).publicKeys : undefined;
const verdict = verifyBundle(bundle, pinnedKeys ? { pinnedKeys } : {});

for (const [check, held] of Object.entries(verdict.checks)) console.log(`${held ? "holds " : "FAILS "} ${check}`);
for (const note of verdict.notes) console.log(`note   ${note}`);
let valid = verdict.valid;
const disclosedAt = options.get("--disclose");
if (disclosedAt) {
  const disclosure = JSON.parse(await readFile(disclosedAt, "utf8")) as Disclosure;
  const shown = verifyDisclosure(bundle, disclosure, pinnedKeys ? { pinnedKeys } : {});
  console.log(shown.holds ? `holds  disclosed ${disclosure.path}` : `FAILS  disclosed ${disclosure.path}: ${shown.reason}`);
  valid = valid && shown.holds;
}
console.log(valid ? `valid  ${String(bundle.record?.id)}` : `invalid: ${verdict.failed ?? "disclosure"}`);
process.exit(valid ? 0 : 1);

/** Loads keys from a JSON file or URL. Keeps both the full `{keyId, publicKey}` entries and just the `publicKey` strings. */
async function loadKeys(source: string): Promise<{ keys: BundleKey[]; publicKeys: string[] }> {
  const text = /^https?:\/\//.test(source) ? await (await fetch(source)).text() : await readFile(source, "utf8");
  const parsed = JSON.parse(text) as { keys?: Array<{ keyId?: unknown; publicKey?: unknown }> } | Array<{ keyId?: unknown; publicKey?: unknown }>;
  const list = Array.isArray(parsed) ? parsed : (parsed.keys ?? []);
  const keys: BundleKey[] = list
    .filter((entry): entry is { keyId: string; publicKey: string } => typeof entry?.keyId === "string" && typeof entry?.publicKey === "string")
    .map((entry) => ({ keyId: entry.keyId, publicKey: entry.publicKey }));
  const publicKeys = keys.map((entry) => entry.publicKey);
  return { keys, publicKeys };
}
