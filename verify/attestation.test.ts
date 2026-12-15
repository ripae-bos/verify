import assert from "node:assert/strict";
import { createPrivateKey, createPublicKey, sign } from "node:crypto";
import { test } from "node:test";
import { canonicalJson, sha256 } from "../contracts/canonical.ts";
import { verifyAttestation, type BundleKey, type DirectoryAttestation } from "./index.ts";

const PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");

/** A tiny ed25519 keypair + sign helper, same pattern as reputation.test.ts. */
function newKey(seedHex: string): { key: BundleKey; sign(message: string): string } {
  const seed = Buffer.from(seedHex, "hex");
  const privateKey = createPrivateKey({ key: Buffer.concat([PKCS8_PREFIX, seed]), format: "der", type: "pkcs8" });
  const spkiDer = createPublicKey(privateKey).export({ format: "der", type: "spki" }) as Buffer;
  const publicKey = spkiDer.subarray(spkiDer.length - 32).toString("base64");
  return {
    key: { keyId: sha256(publicKey), publicKey },
    sign: (message: string) => sign(null, Buffer.from(message, "utf8"), privateKey).toString("base64"),
  };
}

function signedAttestation(overrides: Partial<DirectoryAttestation> = {}, signer = newKey("0".repeat(63) + "a")): { att: DirectoryAttestation; signer: ReturnType<typeof newKey> } {
  const base: Omit<DirectoryAttestation, "signed"> = {
    kind: "ripae-directory-attestation@v1",
    attestationId: "att-1",
    attestor: "alpha-co",
    subject: "beta-co",
    type: "payment-late",
    payload: { daysLate: 3 },
    aboutRecord: null,
    attestedAt: "2026-12-14T10:00:00.000Z",
    expiresAt: null,
    ...overrides,
  };
  const signature = signer.sign(canonicalJson(base));
  return { att: { ...base, signed: { keyId: signer.key.keyId, signature } }, signer };
}

test("verifyAttestation: a well-formed, correctly-signed attestation is valid", () => {
  const { att, signer } = signedAttestation();
  const verdict = verifyAttestation(att, [signer.key]);
  assert.equal(verdict.valid, true, JSON.stringify(verdict));
  assert.deepEqual(verdict.checks, { shape: true, signature: true, keys: true });
});

test("verifyAttestation: a tampered field fails the signature check", () => {
  const { att, signer } = signedAttestation();
  const tampered = { ...att, type: "defect" };
  const verdict = verifyAttestation(tampered, [signer.key]);
  assert.equal(verdict.failed, "signature");
});

test("verifyAttestation: attestor and subject must be distinct legal namespaces", () => {
  const { att, signer } = signedAttestation({ attestor: "alpha-co", subject: "alpha-co" });
  assert.equal(verifyAttestation(att, [signer.key]).failed, "shape");

  const { att: bad } = signedAttestation({ subject: "Beta-Co" });
  assert.equal(verifyAttestation(bad, []).failed, "shape");
});

test("verifyAttestation: missing signed field fails shape", () => {
  const { att } = signedAttestation();
  const { signed: _s, ...unsigned } = att;
  assert.equal(verifyAttestation(unsigned, []).failed, "shape");
});

test("verifyAttestation: pinnedKeys enforces which key may sign", () => {
  const signer = newKey("1".repeat(63) + "a");
  const { att } = signedAttestation({}, signer);
  const otherKey: BundleKey = { keyId: sha256("some-other-key"), publicKey: "some-other-key" };
  const verdict = verifyAttestation(att, [signer.key], { pinnedKeys: [otherKey.publicKey] });
  assert.equal(verdict.failed, "keys");
  assert.deepEqual(verdict.unpinnedKeys, [signer.key.keyId]);
});

test("verifyAttestation: a signature verifiable by no known key fails signature", () => {
  const { att } = signedAttestation();
  // The known key list is empty.
  assert.equal(verifyAttestation(att, []).failed, "signature");
});
