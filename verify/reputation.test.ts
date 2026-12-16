import assert from "node:assert/strict";
import { createPrivateKey, createPublicKey, sign } from "node:crypto";
import { test } from "node:test";
import { canonicalJson, sha256 } from "../contracts/canonical.ts";
import { verifyReputation, type BundleKey, type ReputationBundle, type ReputationBundleV2, type ReputationPausedBundle } from "./index.ts";

const PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");

/** Small helper that mints an ed25519 keypair and signs canonical JSON, so these tests can build a bundle without pulling the server-side signing module. */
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

function signedBundle(overrides: Partial<ReputationBundle> = {}, signer = newKey("0".repeat(63) + "1")): { bundle: ReputationBundle; signer: ReturnType<typeof newKey> } {
  const base: Omit<ReputationBundle, "signed"> = {
    kind: "ripae-reputation@v1",
    definitions: "ripae-reputation-definitions@v1",
    party: "acme-com",
    joined_at: "2026-11-01T00:00:00.000Z",
    computed_at: "2026-12-13T00:00:00.000Z",
    checkpoint: { treeSize: 100, rootHash: "sha256:abcdef" },
    records_total: 3,
    records_by_dealtype: { invoice: 2, service: 1 },
    counterparties_total: 2,
    oldest_record_at: "2026-11-03T18:10:00.000Z",
    newest_record_at: "2026-12-11T09:00:00.000Z",
    records_last_90d: 3,
    tier: "active",
    tier_thresholds: {},
    ...overrides,
  };
  const signature = signer.sign(canonicalJson(base));
  return { bundle: { ...base, signed: { keyId: signer.key.keyId, signature } }, signer };
}

test("a well-formed signed bundle verifies against the key that signed it", () => {
  const { bundle, signer } = signedBundle();
  const verdict = verifyReputation(bundle, [signer.key]);
  assert.equal(verdict.valid, true, JSON.stringify(verdict));
  assert.equal(verdict.checks.shape, true);
  assert.equal(verdict.checks.signature, true);
  assert.equal(verdict.checks.keys, true);
  assert.deepEqual(verdict.unpinnedKeys, []);
});

test("a tampered field changes the canonical JSON, so the signature no longer verifies", () => {
  const { bundle, signer } = signedBundle();
  const tampered: ReputationBundle = { ...bundle, records_total: bundle.records_total + 1 };
  const verdict = verifyReputation(tampered, [signer.key]);
  assert.equal(verdict.valid, false);
  assert.equal(verdict.failed, "signature");
});

test("a key list that does not carry the signing key fails the signature check with a clear note", () => {
  const { bundle } = signedBundle();
  const stranger = newKey("0".repeat(63) + "2");
  const verdict = verifyReputation(bundle, [stranger.key]);
  assert.equal(verdict.valid, false);
  assert.equal(verdict.failed, "signature");
  assert.match(verdict.notes.join(" "), /No key with id/);
});

test("pinnedKeys enforces exactly which signing key is accepted", () => {
  const { bundle, signer } = signedBundle();
  const unpinned = verifyReputation(bundle, [signer.key], { pinnedKeys: ["other-public-key-base64"] });
  assert.equal(unpinned.valid, false);
  assert.equal(unpinned.failed, "keys");
  assert.deepEqual(unpinned.unpinnedKeys, [signer.key.keyId]);

  const pinned = verifyReputation(bundle, [signer.key], { pinnedKeys: [signer.key.publicKey] });
  assert.equal(pinned.valid, true, JSON.stringify(pinned));
});

test("a bundle with the wrong kind, a bad party namespace, or a missing signed field fails shape", () => {
  const { signer } = signedBundle();
  assert.equal(verifyReputation({ ...signedBundle().bundle, kind: "wrong@v1" } as unknown as ReputationBundle, [signer.key]).failed, "shape");
  assert.equal(verifyReputation({ ...signedBundle().bundle, party: "Acme-Com" }, [signer.key]).failed, "shape");
  const missingSigned = { ...signedBundle().bundle } as { signed?: unknown };
  delete missingSigned.signed;
  assert.equal(verifyReputation(missingSigned as unknown as ReputationBundle, [signer.key]).failed, "shape");
});

test("a definitions version that does not start with ripae-reputation-definitions@v fails shape, so an unknown schema is rejected", () => {
  const { bundle, signer } = signedBundle({ definitions: "legacy-definitions@v1" });
  const verdict = verifyReputation(bundle, [signer.key]);
  assert.equal(verdict.failed, "shape");
});

test("a paused-publication response is verified as paused, with no signature expected", () => {
  const paused: ReputationPausedBundle = { kind: "ripae-reputation-paused@v1", party: "acme-com", paused_at: "2026-12-13T00:00:00.000Z" };
  const verdict = verifyReputation(paused, []);
  assert.equal(verdict.valid, true, JSON.stringify(verdict));
  assert.equal(verdict.paused, true);
  assert.equal(verdict.pausedAt, "2026-12-13T00:00:00.000Z");
  assert.equal(verdict.failed, null);
  assert.match(verdict.notes.join(" "), /Publication is paused for acme-com/);
});

test("a paused response with a bad party namespace fails shape, even though its kind is recognized", () => {
  const bad = { kind: "ripae-reputation-paused@v1", party: "Acme-Com", paused_at: "2026-12-13T00:00:00.000Z" };
  const verdict = verifyReputation(bad, []);
  assert.equal(verdict.valid, false);
  assert.equal(verdict.paused, false);
  assert.equal(verdict.failed, "shape");
});

test("a paused response missing paused_at fails shape", () => {
  const bad = { kind: "ripae-reputation-paused@v1", party: "acme-com" };
  const verdict = verifyReputation(bad, []);
  assert.equal(verdict.valid, false);
  assert.equal(verdict.failed, "shape");
});

test("a signed bundle for a party under pause is still verifiable: pause is a server state, not a bundle property", () => {
  // If a caller independently holds a cached bundle the server used to sign, verifyReputation on it still passes;
  // the paused state is signaled only by the server's paused response, which verifyReputation accepts separately.
  const { bundle, signer } = signedBundle();
  const verdict = verifyReputation(bundle, [signer.key]);
  assert.equal(verdict.valid, true);
  assert.equal(verdict.paused, false);
});

const V2_COUNTS = {
  attestations_about_total: 2,
  attestations_about_by_type: { "payment-on-time": 1, defect: 0, vouch: 1 },
  attestors_distinct: 2,
  newest_about_at: "2026-12-10T00:00:00.000Z",
  vouches_about_total: 1,
  vouches_about_by_tier: { active: 1, established: 0, sector: 0 },
};

function signedV2(overrides: Record<string, unknown> = {}, signer = newKey("0".repeat(63) + "1")): { bundle: ReputationBundleV2; signer: ReturnType<typeof newKey> } {
  const { bundle: v1 } = signedBundle({}, signer);
  const { signed: _signed, ...facts } = v1;
  const base = { ...facts, kind: "ripae-reputation@v2" as const, definitions: "ripae-reputation-definitions@v2", ...V2_COUNTS, ...overrides };
  return { bundle: { ...base, signed: { keyId: signer.key.keyId, signature: signer.sign(canonicalJson(base)) } } as ReputationBundleV2, signer };
}

test("a signed v2 bundle with attestation counts verifies, and a tampered count fails the signature", () => {
  const { bundle, signer } = signedV2();
  const verdict = verifyReputation(bundle, [signer.key], { pinnedKeys: [signer.key.publicKey] });
  assert.equal(verdict.valid, true, JSON.stringify(verdict));
  const tampered = { ...bundle, attestations_about_total: 0 };
  assert.equal(verifyReputation(tampered, [signer.key]).failed, "signature");
});

test("a v2 bundle whose counts are missing or malformed fails shape", () => {
  const { signer } = signedV2();
  const { bundle: missing } = signedV2({ attestations_about_total: undefined });
  assert.equal(verifyReputation(missing, [signer.key]).failed, "shape");
  const { bundle: negative } = signedV2({ vouches_about_total: -1 });
  assert.equal(verifyReputation(negative, [signer.key]).failed, "shape");
  const { bundle: noTiers } = signedV2({ vouches_about_by_tier: { active: 1 } });
  assert.equal(verifyReputation(noTiers, [signer.key]).failed, "shape");
});

test("a kind paired with the other version's definitions fails shape", () => {
  const { signer } = signedV2();
  const { bundle: v2WithV1Definitions } = signedV2({ definitions: "ripae-reputation-definitions@v1" });
  assert.equal(verifyReputation(v2WithV1Definitions, [signer.key]).failed, "shape");
  const { bundle: v1WithV2Definitions } = signedBundle({ definitions: "ripae-reputation-definitions@v2" }, signer);
  assert.equal(verifyReputation(v1WithV2Definitions, [signer.key]).failed, "shape");
});

test("an unknown kind still fails shape, and v1 still verifies unchanged", () => {
  const { bundle: v1, signer } = signedBundle();
  assert.equal(verifyReputation(v1, [signer.key]).valid, true);
  const { bundle: v3 } = signedV2({ kind: "ripae-reputation@v3" });
  assert.equal(verifyReputation(v3, [signer.key]).failed, "shape");
});
