#!/usr/bin/env node

/** Checks a record bundle offline: `npx @ripae/verify bundle.json`. With --keys it also pins Ripae's published keys. */
import { readFile } from "node:fs/promises";
import { verifyBundle, verifyDisclosure, type Disclosure, type RecordBundle } from "./index.ts";

const [file, ...rest] = process.argv.slice(2);
const options = new Map<string, string>();
for (let index = 0; index < rest.length; index += 2) options.set(rest[index] ?? "", rest[index + 1] ?? "");
const known = [...options.keys()].every((flag) => flag === "--keys" || flag === "--disclose") && [...options.values()].every(Boolean);
if (!file || !known) {
  console.error("usage: npx @ripae/verify <bundle.json> [--keys <keys.json path or URL>] [--disclose <disclosure.json with path, value, salt>]");
  process.exit(2);
}

const bundle = JSON.parse(await readFile(file, "utf8")) as RecordBundle;
const keysAt = options.get("--keys");
const pinnedKeys = keysAt ? await readKeys(keysAt) : undefined;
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

async function readKeys(source: string): Promise<string[]> {
  const text = /^https?:\/\//.test(source) ? await (await fetch(source)).text() : await readFile(source, "utf8");
  const parsed = JSON.parse(text) as { keys?: Array<{ publicKey?: unknown }> } | Array<{ publicKey?: unknown }>;
  const keys = Array.isArray(parsed) ? parsed : (parsed.keys ?? []);
  return keys.map((key) => key.publicKey).filter((key): key is string => typeof key === "string");
}
