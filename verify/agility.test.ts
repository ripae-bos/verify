import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import { readFileSync } from "node:fs";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { algorithmHolds, verifyBundle, type RecordBundle } from "./index.ts";

const bundleFile = path.join(path.dirname(fileURLToPath(import.meta.url)), "../fixtures/sample-bundle.json");
const sample = (): RecordBundle => JSON.parse(readFileSync(bundleFile, "utf8")) as RecordBundle;

function signed(message: string): { publicKey: string; signature: string } {
  const pair = generateKeyPairSync("ed25519");
  const der = pair.publicKey.export({ format: "der", type: "spki" });
  return { publicKey: der.subarray(der.length - 32).toString("base64"), signature: sign(null, Buffer.from(message), pair.privateKey).toString("base64") };
}

test("a signature that names no algorithm, or ed25519, is checked as Ed25519", () => {
  const { publicKey, signature } = signed("hello");
  assert.equal(algorithmHolds(undefined, publicKey, "hello", signature), true);
  assert.equal(algorithmHolds("ed25519", publicKey, "hello", signature), true);
  assert.equal(algorithmHolds("ed25519", publicKey, "hellO", signature), false);
});

test("an algorithm this verifier does not know fails closed, even over a signature that would hold as Ed25519", () => {
  const { publicKey, signature } = signed("hello");
  for (const named of ["ml-dsa-87", "ed25519+ml-dsa-87", "", "ED25519", null, 7, {}]) assert.equal(algorithmHolds(named, publicKey, "hello", signature), false, String(named));
});

test("a checkpoint is checked under the algorithm of the key that signed it, so a key naming an unknown one fails the checkpoint", () => {
  const bundle = sample();
  assert.equal(verifyBundle(bundle).checks.checkpoint, true);
  const checkpointKeyId = bundle.inclusion.checkpoint.keyId;
  const named = { ...bundle, keys: bundle.keys.map((key) => (key.keyId === checkpointKeyId ? { ...key, algorithm: "ed25519" } : key)) };
  assert.equal(verifyBundle(named).checks.checkpoint, true);
  const unknown = { ...bundle, keys: bundle.keys.map((key) => (key.keyId === checkpointKeyId ? { ...key, algorithm: "ml-dsa-87" } : key)) };
  const verdict = verifyBundle(unknown);
  assert.equal(verdict.checks.checkpoint, false);
  assert.equal(verdict.valid, false);
});

test("a seal that names an algorithm this verifier does not know fails the seal check", () => {
  const bundle = sample();
  const record = { ...bundle.record, seal: { ...(bundle.record.seal as Record<string, unknown>), algorithm: "ml-dsa-87" } };
  assert.equal(verifyBundle({ ...bundle, record }).checks.seal, false);
});
