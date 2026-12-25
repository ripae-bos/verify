import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import { readFileSync } from "node:fs";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { isSignatureAlgorithm, ML_DSA_87_PUBLIC_KEY_BYTES, publicKeyShapeHolds } from "../contracts/canonical.ts";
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
  for (const named of ["falcon-1024", "ed25519+falcon-1024", "", "ED25519", null, 7, {}]) assert.equal(algorithmHolds(named, publicKey, "hello", signature), false, String(named));
});

test("a checkpoint is checked under the algorithm of the key that signed it, so a key naming an unknown one fails the checkpoint", () => {
  const bundle = sample();
  assert.equal(verifyBundle(bundle).checks.checkpoint, true);
  const checkpointKeyId = bundle.inclusion.checkpoint.keyId;
  const named = { ...bundle, keys: bundle.keys.map((key) => (key.keyId === checkpointKeyId ? { ...key, algorithm: "ed25519" } : key)) };
  assert.equal(verifyBundle(named).checks.checkpoint, true);
  const unknown = { ...bundle, keys: bundle.keys.map((key) => (key.keyId === checkpointKeyId ? { ...key, algorithm: "falcon-1024" } : key)) };
  const verdict = verifyBundle(unknown);
  assert.equal(verdict.checks.checkpoint, false);
  assert.equal(verdict.valid, false);
});

test("a seal that names an algorithm this verifier does not know fails the seal check", () => {
  const bundle = sample();
  const record = { ...bundle.record, seal: { ...(bundle.record.seal as Record<string, unknown>), algorithm: "falcon-1024" } };
  assert.equal(verifyBundle({ ...bundle, record }).checks.seal, false);
});

test("a key's shape belongs to its algorithm, and an algorithm nobody knows has no valid key", () => {
  const { publicKey } = signed("hello");
  assert.equal(isSignatureAlgorithm("ed25519"), true);
  for (const named of ["falcon-1024", "", "ED25519", undefined, null]) assert.equal(isSignatureAlgorithm(named), false, String(named));
  assert.equal(publicKeyShapeHolds("ed25519", publicKey), true);
  assert.equal(publicKeyShapeHolds("ed25519", Buffer.alloc(31).toString("base64")), false);
  assert.equal(publicKeyShapeHolds("ed25519", Buffer.alloc(2592).toString("base64")), false);
  assert.equal(publicKeyShapeHolds("falcon-1024" as "ed25519", publicKey), false);
});

test("a seal must name the algorithm its key was published under", () => {
  const bundle = sample();
  const sealKeyId = (bundle.record.seal as { keyId: string }).keyId;
  const other = { ...bundle, keys: bundle.keys.map((key) => (key.keyId === sealKeyId ? { ...key, algorithm: "falcon-1024" } : key)) };
  assert.equal(verifyBundle(other).checks.seal, false);
  const none = { ...bundle, keys: bundle.keys.map((key) => (key.keyId === sealKeyId ? { publicKey: key.publicKey, keyId: key.keyId } : key)) };
  assert.equal(verifyBundle(none).checks.seal, true, "a key list from before the field names no algorithm, and the seal's own name stands");
});

// The verifier package runs on Node 20 and up. A Node without ML-DSA answers false for an ML-DSA signature, which these tests would
// read as a failure, so they stand down there. The server's own tests (standardize/ruling/mlDsaKey.test.ts) do not: Ripae's runtime must have it.
const mlDsa = (() => {
  try {
    generateKeyPairSync("ml-dsa-87");
    return {};
  } catch {
    return { skip: "this Node has no ML-DSA" };
  }
})();

function mlDsaSigned(message: string): { publicKey: string; signature: string } {
  const pair = generateKeyPairSync("ml-dsa-87");
  const der = pair.publicKey.export({ format: "der", type: "spki" });
  return { publicKey: der.subarray(der.length - ML_DSA_87_PUBLIC_KEY_BYTES).toString("base64"), signature: sign(null, Buffer.from(message), pair.privateKey).toString("base64") };
}

test("an ML-DSA-87 signature holds under its own name and under no other", mlDsa, () => {
  const { publicKey, signature } = mlDsaSigned("hello");
  assert.equal(isSignatureAlgorithm("ml-dsa-87"), true);
  assert.equal(publicKeyShapeHolds("ml-dsa-87", publicKey), true);
  assert.equal(algorithmHolds("ml-dsa-87", publicKey, "hello", signature), true);
  assert.equal(algorithmHolds("ml-dsa-87", publicKey, "hellO", signature), false, "a changed message");
  assert.equal(algorithmHolds("ml-dsa-87", mlDsaSigned("hello").publicKey, "hello", signature), false, "another key");
  assert.equal(algorithmHolds("ml-dsa-87", publicKey, "hello", Buffer.from(signature, "base64").subarray(1).toString("base64")), false, "a short signature");
  assert.equal(algorithmHolds("ml-dsa-87", publicKey, "hello", ""), false);
  assert.equal(algorithmHolds(undefined, publicKey, "hello", signature), false, "a signature that names nothing is Ed25519, and this key is not");
  assert.equal(algorithmHolds("ed25519", publicKey, "hello", signature), false);
});

test("an Ed25519 signature does not hold as ML-DSA-87, and the key shapes are not interchangeable", mlDsa, () => {
  const classic = signed("hello");
  assert.equal(algorithmHolds("ml-dsa-87", classic.publicKey, "hello", classic.signature), false);
  assert.equal(publicKeyShapeHolds("ml-dsa-87", classic.publicKey), false);
  assert.equal(publicKeyShapeHolds("ed25519", mlDsaSigned("x").publicKey), false);
  assert.equal(publicKeyShapeHolds("ml-dsa-87", Buffer.alloc(ML_DSA_87_PUBLIC_KEY_BYTES - 1).toString("base64")), false);
  assert.equal(publicKeyShapeHolds("ml-dsa-87", `${mlDsaSigned("x").publicKey}\n`), false, "a key must be its own canonical base64");
});
