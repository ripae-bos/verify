// Each import names the one file it needs, so the published package carries only what the checker runs.
import { algorithmHolds, canonicalJson, contentDigest, ed25519Holds, sha256 } from "../contracts/canonical.ts";
import { consistencyHolds, inclusionHolds } from "../contracts/merkle.ts";
import { disclosureHolds } from "../reason/commitments.ts";
import { foldConfirm, type ConfirmClaim, type MatchProfile } from "../reason/matchConfirm.ts";

export { algorithmHolds, ed25519Holds } from "../contracts/canonical.ts";
export { jwkFor, verifyAgentCard, type Ed25519Jwk } from "../contracts/agentCard.ts";
export { verifyOffer, type OfferVerdict } from "../contracts/credit.ts";
export { checkFit, type FitMiss, type FitResult, type FitWindow } from "../reason/creditFit.ts";

export const PACKAGE_NAME = "@ripae/verify" as const;

/** Identifiers sealed before the name was Ripae. Verification accepts them. New records use the Ripae identifiers. */
const PREVIOUS_KINDS = {
  bundle: "parley-record-bundle@v1",
  checkpoint: "parley-checkpoint@v1",
  claim: "parley-claim@v1",
  attestation: "parley-attestation@v1",
} as const;
const ATTESTED = new Set(["ripae_attested", "parley_attested"]);

export const BUNDLE_CHECKS = ["entry", "seal", "signatures", "content", "inclusion", "checkpoint", "keys"] as const;

export type BundleCheck = (typeof BUNDLE_CHECKS)[number];

export interface BundleKey {
  keyId: string;
  publicKey: string;
  algorithm?: string;
  publishedAt?: string;
}

export interface RecordBundle {
  kind: "ripae-record-bundle@v1";
  record: Record<string, unknown>;
  entry: { position: number; recordId: string; collection: string; recordedAt: string; body: string; previousHash: string; recordHash: string };
  inclusion: {
    leafIndex: number;
    treeSize: number;
    path: string[];
    checkpoint: { kind: "ripae-checkpoint@v1"; treeSize: number; rootHash: string; issuedAt: string; keyId: string; signature: string; pq?: PostQuantumLeg };
  };
  keys: BundleKey[];
  profile?: MatchProfile;
  claims?: Array<{ party: string; agentId?: string; contentHash: string; content?: Record<string, unknown> }>;
}

export interface BundleVerdict {
  valid: boolean;
  checks: Record<BundleCheck, boolean>;
  failed: BundleCheck | null;
  notes: string[];
  unpinnedKeys: string[];
}

/** The ML-DSA-87 leg of a hybrid seal (as `value`) or checkpoint (as `signature`), over the same message as the Ed25519 leg. */
export interface PostQuantumLeg {
  algorithm: "ml-dsa-87";
  keyId: string;
  value?: string;
  signature?: string;
}

export interface SignedCheckpoint {
  kind: "ripae-checkpoint@v1";
  treeSize: number;
  rootHash: string;
  issuedAt: string;
  keyId: string;
  signature: string;
  pq?: PostQuantumLeg;
}

/**
 * The ML-DSA leg of a seal or checkpoint. No leg is `present: false`, which is fine unless a post-quantum leg is required. A leg that
 * is there must name ML-DSA-87, be signed by a key in the list that names that algorithm, and hold. A bad leg is never ignored.
 */
function postQuantumLeg(
  leg: unknown,
  field: "value" | "signature",
  keyFor: (keyId: unknown) => BundleKey | undefined,
  holds: (key: BundleKey, signature: string) => boolean,
): { ok: boolean; present: boolean; key?: BundleKey } {
  if (leg === undefined) return { ok: true, present: false };
  if (!isObject(leg) || leg.algorithm !== "ml-dsa-87" || typeof leg[field] !== "string") return { ok: false, present: true };
  const key = keyFor(leg.keyId);
  if (key === undefined || key.algorithm !== "ml-dsa-87") return { ok: false, present: true };
  return { ok: holds(key, leg[field] as string), present: true, key };
}

export const CONSISTENCY_CHECKS = ["older", "newer", "extends"] as const;

export type ConsistencyCheck = (typeof CONSISTENCY_CHECKS)[number];

/**
 * Checks that a later checkpoint extends an earlier one: both are signed by a key you hold, and the proof shows
 * the earlier ledger is a prefix of the later one. A rewritten or dropped entry fails `extends`.
 */
export function verifyConsistency(input: { older: SignedCheckpoint; newer: SignedCheckpoint; proof: readonly string[]; keys: readonly BundleKey[]; requirePostQuantum?: boolean }): {
  valid: boolean;
  checks: Record<ConsistencyCheck, boolean>;
  failed: ConsistencyCheck | null;
  notes: string[];
} {
  const notes: string[] = [];
  const signed = (checkpoint: SignedCheckpoint, which: string): boolean => {
    const key = input.keys.find((entry) => entry.keyId === checkpoint.keyId && sha256(entry.publicKey) === entry.keyId);
    const ok = isObject(checkpoint) && (checkpoint.kind === "ripae-checkpoint@v1" || checkpoint.kind === PREVIOUS_KINDS.checkpoint) && key !== undefined && checkpointHolds(key, checkpoint, checkpoint.signature);
    if (!ok) notes.push(`The ${which} checkpoint is not signed by one of the keys given.`);
    const leg = ok
      ? postQuantumLeg(checkpoint.pq, "signature", (keyId) => input.keys.find((entry) => entry.keyId === keyId && sha256(entry.publicKey) === entry.keyId), (pqKey, value) => checkpointHolds(pqKey, checkpoint, value, "ml-dsa-87"))
      : { ok: true, present: true };
    if (!leg.ok) notes.push(`The ${which} checkpoint's post-quantum signature does not hold.`);
    else if (ok && !leg.present && input.requirePostQuantum) notes.push(`The ${which} checkpoint carries no post-quantum signature, and one was required.`);
    return ok && leg.ok && (leg.present || !input.requirePostQuantum);
  };
  const older = signed(input.older, "earlier");
  const newer = signed(input.newer, "later");
  const extendsOk =
    Array.isArray(input.proof) && consistencyHolds(input.older?.treeSize, input.newer?.treeSize, input.older?.rootHash, input.newer?.rootHash, input.proof);
  if (!extendsOk) notes.push("The later checkpoint does not extend the earlier one with this proof.");
  const checks: Record<ConsistencyCheck, boolean> = { older, newer, extends: extendsOk };
  const failed = CONSISTENCY_CHECKS.find((check) => !checks[check]) ?? null;
  return { valid: failed === null, checks, failed, notes };
}

export function checkpointMessage(checkpoint: { kind: string; treeSize: number; rootHash: string; issuedAt: string }): string {
  return canonicalJson({ kind: checkpoint.kind, treeSize: checkpoint.treeSize, rootHash: checkpoint.rootHash, issuedAt: checkpoint.issuedAt });
}

/** A checkpoint signed after the rename uses its Ripae kind. One signed before it verifies under the previous kind. */
/** The checkpoint names no algorithm. The key that signed it does, and a key that names none is Ed25519. */
function checkpointHolds(key: BundleKey, checkpoint: { kind: string; treeSize: number; rootHash: string; issuedAt: string }, signature: string, algorithm: unknown = key.algorithm): boolean {
  const fields = { treeSize: checkpoint.treeSize, rootHash: checkpoint.rootHash, issuedAt: checkpoint.issuedAt };
  return [checkpoint.kind, "ripae-checkpoint@v1", PREVIOUS_KINDS.checkpoint].some((kind) => algorithmHolds(algorithm, key.publicKey, canonicalJson({ kind, ...fields }), signature));
}

/**
 * The seven checks in docs/record-bundle.md. Every check runs. `failed` names the first that did not hold.
 * With `pinnedKeys`, a key used by the bundle and not pinned fails `keys`. Without it, those keys are listed as unpinned.
 * A seal or checkpoint that carries an ML-DSA-87 leg must hold under it too. With `requirePostQuantum`, both must carry one.
 */
export function verifyBundle(bundle: RecordBundle, options: { pinnedKeys?: readonly string[]; requirePostQuantum?: boolean } = {}): BundleVerdict {
  const notes: string[] = [];
  const record = isObject(bundle?.record) ? bundle.record : {};
  const keys = Array.isArray(bundle?.keys) ? bundle.keys.filter((key) => isObject(key) && typeof key.keyId === "string" && typeof key.publicKey === "string") : [];
  const keyFor = (keyId: unknown) => keys.find((key) => key.keyId === keyId && sha256(key.publicKey) === key.keyId);
  const used = new Set<string>();

  const entry = bundle?.entry;
  const entryOk =
    isObject(entry) &&
    entry.body === canonicalJson(record) &&
    entry.recordId === record.id &&
    entry.recordHash ===
      contentDigest({ position: entry.position, recordId: entry.recordId, collection: entry.collection, recordedAt: entry.recordedAt, body: entry.body, previousHash: entry.previousHash });
  if (!entryOk) notes.push("The ledger entry does not hash to its record hash, or its body is not this record.");

  const unsigned = { ...record };
  delete unsigned.id;
  delete unsigned.seal;
  const seal = isObject(record.seal) ? record.seal : {};
  const sealKey = keyFor(seal.keyId);
  if (sealKey) used.add(sealKey.publicKey);
  const sealOk =
    record.id === `confirm-record:${contentDigest(unsigned)}` &&
    typeof seal.algorithm === "string" &&
    (sealKey?.algorithm === undefined || sealKey.algorithm === seal.algorithm) &&
    sealKey !== undefined &&
    typeof seal.value === "string" &&
    algorithmHolds(seal.algorithm, sealKey.publicKey, canonicalJson(unsigned), seal.value);
  const sealPq = postQuantumLeg(seal.pq, "value", keyFor, (key, value) => algorithmHolds("ml-dsa-87", key.publicKey, canonicalJson(unsigned), value));
  if (sealPq.key) used.add(sealPq.key.publicKey);
  if (!sealPq.ok) notes.push("Ripae's post-quantum signature on this record does not hold.");
  else if (!sealPq.present && options.requirePostQuantum) notes.push("This record's seal carries no post-quantum signature, and one was required.");
  const sealWhole = sealOk && sealPq.ok && (sealPq.present || !options.requirePostQuantum);
  if (!sealOk) notes.push("Ripae's seal does not hold over this record.");

  const parties = Array.isArray(record.parties) ? record.parties.filter((party): party is string => typeof party === "string") : [];
  const signatures = Array.isArray(record.signatures) ? record.signatures.filter(isObject) : [];
  // Two sides, or three where the deal type names a third. All parties sign, and each is a different company.
  const sides = signatures.length;
  const signaturesOk =
    (sides === 2 || sides === 3) &&
    parties.length === sides &&
    Array.isArray(record.claimIds) &&
    record.claimIds.length === sides &&
    signatures.every((signature) => signature.contentHash === record.sharedHash || record.sharedHash === null) &&
    signatures.every((signature) => {
      const result = signatureHolds(record, signature, parties, keyFor);
      if (result.key) used.add(result.key);
      return result.ok;
    }) &&
    (signatures.every((signature) => signature.assurance === undefined) || new Set(signatures.map((signature) => signature.party)).size === sides);
  if (!signaturesOk) notes.push("A signature in the record does not hold.");

  const claims = Array.isArray(bundle?.claims) ? bundle.claims.filter(isObject) : [];
  let contentOk = claims.every((claim) => {
    if (claim.content === undefined) return true;
    const signature = signatures.find((entry) => entry.party === claim.party || (entry.party === undefined && entry.contentHash === claim.contentHash));
    return isObject(claim.content) && contentDigest(claim.content) === claim.contentHash && signature?.contentHash === claim.contentHash;
  });
  const withContent = claims.filter((claim) => isObject(claim.content));
  const expectedSides = bundle.profile?.sides?.side_c !== undefined ? 3 : 2;
  if (contentOk && withContent.length === expectedSides && bundle.profile) {
    const folded = foldConfirm(
      withContent.map((claim, index) => toClaim(claim, index)),
      bundle.profile,
      null,
    );
    contentOk = folded.state === "agreed" && "projectionHash" in folded && folded.projectionHash === record.projectionHash;
  }
  if (!contentOk) notes.push("The content shown does not match what was signed.");
  if (withContent.length === 0) notes.push("No content was shown. The record proves what was signed by hash only.");

  const inclusion = bundle?.inclusion;
  const checkpoint = isObject(inclusion) && isObject(inclusion.checkpoint) ? inclusion.checkpoint : null;
  const inclusionOk =
    isObject(inclusion) &&
    checkpoint !== null &&
    isObject(entry) &&
    inclusion.leafIndex === entry.position &&
    inclusion.treeSize === checkpoint.treeSize &&
    Array.isArray(inclusion.path) &&
    inclusionHolds(entry.recordHash, inclusion.leafIndex, inclusion.treeSize, inclusion.path, checkpoint.rootHash);
  if (!inclusionOk) notes.push("The inclusion proof does not lead to the checkpoint.");

  const checkpointKey = checkpoint ? keyFor(checkpoint.keyId) : undefined;
  if (checkpointKey) used.add(checkpointKey.publicKey);
  const checkpointOk =
    checkpoint !== null &&
    (checkpoint.kind === "ripae-checkpoint@v1" || checkpoint.kind === PREVIOUS_KINDS.checkpoint) &&
    checkpointKey !== undefined &&
    checkpointHolds(checkpointKey, checkpoint, checkpoint.signature);
  const checkpointPq = checkpoint
    ? postQuantumLeg(checkpoint.pq, "signature", keyFor, (key, value) => checkpointHolds(key, checkpoint as SignedCheckpoint, value, "ml-dsa-87"))
    : { ok: true, present: false, key: undefined };
  if (checkpointPq.key) used.add(checkpointPq.key.publicKey);
  if (!checkpointPq.ok) notes.push("The checkpoint's post-quantum signature does not hold.");
  else if (checkpoint && !checkpointPq.present && options.requirePostQuantum) notes.push("The checkpoint carries no post-quantum signature, and one was required.");
  const checkpointWhole = checkpointOk && checkpointPq.ok && (checkpointPq.present || !options.requirePostQuantum);
  if (!checkpointOk) notes.push("The checkpoint is not signed by a Ripae key in the bundle.");

  const ripaeKeys = new Set([sealKey?.publicKey, sealPq.key?.publicKey, checkpointKey?.publicKey, checkpointPq.key?.publicKey, ...signatures.filter((entry) => ATTESTED.has(String(entry.assurance))).map((entry) => String(entry.publicKey))].filter((key): key is string => typeof key === "string"));
  const unpinnedKeys = options.pinnedKeys ? [...ripaeKeys].filter((key) => !options.pinnedKeys?.includes(key)) : [...ripaeKeys];
  const keysOk = options.pinnedKeys ? unpinnedKeys.length === 0 : true;
  if (!options.pinnedKeys) notes.push("Ripae's keys were taken from the bundle. Pin them from a published source to rely on them.");
  else if (!keysOk) notes.push("A Ripae key in this bundle is not one of the pinned keys.");

  const checks: Record<BundleCheck, boolean> = {
    entry: entryOk,
    seal: sealWhole,
    signatures: signaturesOk,
    content: contentOk,
    inclusion: inclusionOk,
    checkpoint: checkpointWhole,
    keys: keysOk,
  };
  const failed = BUNDLE_CHECKS.find((check) => !checks[check]) ?? null;
  return { valid: failed === null, checks, failed, notes, unpinnedKeys };
}

export const REPUTATION_CHECKS = ["shape", "signature", "keys"] as const;

export type ReputationCheck = (typeof REPUTATION_CHECKS)[number];

export interface ReputationBundle {
  kind: "ripae-reputation@v1";
  definitions: string;
  party: string;
  joined_at: string | null;
  computed_at: string;
  checkpoint: { treeSize: number; rootHash: string } | null;
  records_total: number;
  records_by_dealtype: Record<string, number>;
  counterparties_total: number;
  oldest_record_at: string | null;
  newest_record_at: string | null;
  records_last_90d: number;
  tier: "verified" | "active" | "established" | "sector" | null;
  tier_thresholds: Record<string, unknown>;
  signed: { keyId: string; signature: string };
}

/**
 * `ripae-reputation@v2`: every v1 field plus counts of live attestations about the party. The tier and
 * thresholds are the same as v1 and never read attestations. A count says how many claims other parties signed, not that
 * any of them is true. A vouch counts only while its attestor is at least `active`.
 */
export interface ReputationBundleV2 extends Omit<ReputationBundle, "kind"> {
  kind: "ripae-reputation@v2";
  attestations_about_total: number;
  attestations_about_by_type: Record<string, number>;
  attestors_distinct: number;
  newest_about_at: string | null;
  vouches_about_total: number;
  vouches_about_by_tier: { active: number; established: number; sector: number };
}

/**
 * A paused-publication response from Ripae for a party whose bundle is held under a dispute, counsel brief q10.
 * The server returns this body with a 503; the kind is enough to tell paused apart from a malformed bundle.
 * A paused response carries no signature: there is no bundle to attest to.
 */
export interface ReputationPausedBundle {
  kind: "ripae-reputation-paused@v1";
  party: string;
  paused_at: string;
}

export interface ReputationVerdict {
  valid: boolean;
  /** True when the input was a well-formed paused response. The signature and keys checks are not run in that case. */
  paused: boolean;
  /** The pause's start, when paused. */
  pausedAt?: string;
  checks: Record<ReputationCheck, boolean>;
  failed: ReputationCheck | null;
  notes: string[];
  unpinnedKeys: string[];
}

/**
 * Checks a signed reputation bundle against Ripae's published keys. A paused-publication response is also
 * accepted (counsel brief q10): the verdict's `paused` is then true, no signature is expected, and `valid`
 * reflects only that the paused shape was well formed.
 *
 * `shape` fails when the kind is neither `ripae-reputation@v1` nor `ripae-reputation@v2` (a v2 body must also carry well-formed attestation counts), the definitions version is not the one that kind pins (`ripae-reputation-definitions@v1` for v1, `@v2` for v2),
 * the party is not a legal namespace, or the `signed` field is missing. `signature` fails when the signature does
 * not verify over `canonicalJson(bundle without signed)` under the public key whose hash is `signed.keyId`.
 * With `pinnedKeys`, a bundle signed by a key not in the list fails `keys`.
 */
export function verifyReputation(bundle: ReputationBundle | ReputationBundleV2 | ReputationPausedBundle | unknown, keys: readonly BundleKey[], options: { pinnedKeys?: readonly string[] } = {}): ReputationVerdict {
  const notes: string[] = [];
  const unpinnedKeys: string[] = [];

  if (isObject(bundle) && (bundle as { kind?: unknown }).kind === "ripae-reputation-paused@v1") {
    const paused = bundle as unknown as ReputationPausedBundle;
    const pausedShape =
      typeof paused.party === "string" &&
      /^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$/.test(paused.party) &&
      typeof paused.paused_at === "string" &&
      paused.paused_at.length > 0;
    if (!pausedShape) {
      notes.push("The paused response is not in the expected shape.");
      return { valid: false, paused: false, checks: { shape: false, signature: true, keys: true }, failed: "shape", notes, unpinnedKeys };
    }
    notes.push(`Publication is paused for ${paused.party} since ${paused.paused_at}. The bundle is not published.`);
    return { valid: true, paused: true, pausedAt: paused.paused_at, checks: { shape: true, signature: true, keys: true }, failed: null, notes, unpinnedKeys };
  }

  const asFull = bundle as unknown as ReputationBundle;
  const kind = (bundle as { kind?: unknown } | null)?.kind;
  const shape =
    isObject(bundle) &&
    ((kind === "ripae-reputation@v1" && asFull.definitions === "ripae-reputation-definitions@v1") ||
      (kind === "ripae-reputation@v2" && asFull.definitions === "ripae-reputation-definitions@v2" && hasAttestationCounts(bundle))) &&
    typeof asFull.party === "string" &&
    /^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$/.test(asFull.party) &&
    isObject(asFull.signed) &&
    typeof asFull.signed.keyId === "string" &&
    typeof asFull.signed.signature === "string";
  if (!shape) notes.push("The bundle is not a Ripae reputation bundle in the expected shape.");

  const full = asFull;
  const known = keys.filter((entry) => isObject(entry) && typeof entry.keyId === "string" && typeof entry.publicKey === "string" && sha256(entry.publicKey) === entry.keyId);
  const key = shape ? known.find((entry) => entry.keyId === full.signed.keyId) : undefined;
  const { signed: _signed, ...unsigned } = (bundle ?? {}) as ReputationBundle;
  const signature = shape && key !== undefined && ed25519Holds(key.publicKey, canonicalJson(unsigned), full.signed.signature);
  if (shape && !signature) notes.push(key === undefined ? `No key with id ${full.signed.keyId} was given.` : "The signature does not verify under the key the bundle names.");

  const pinned = options.pinnedKeys;
  let keysOk = true;
  if (shape && pinned !== undefined) {
    const signingPublicKey = key?.publicKey;
    if (signingPublicKey === undefined || !pinned.includes(signingPublicKey)) {
      keysOk = false;
      unpinnedKeys.push(full.signed.keyId);
      notes.push(`The signing key ${full.signed.keyId} is not in the pinned set.`);
    }
  }

  const checks: Record<ReputationCheck, boolean> = { shape, signature, keys: keysOk };
  const failed = REPUTATION_CHECKS.find((check) => !checks[check]) ?? null;
  return { valid: failed === null, paused: false, checks, failed, notes, unpinnedKeys };
}

const isCount = (value: unknown): boolean => typeof value === "number" && Number.isInteger(value) && value >= 0;

/** The fields `ripae-reputation@v2` adds: counts are non-negative integers, and the two breakdowns are objects of counts. */
function hasAttestationCounts(bundle: Record<string, unknown>): boolean {
  const byType = bundle.attestations_about_by_type;
  const byTier = bundle.vouches_about_by_tier;
  return (
    isCount(bundle.attestations_about_total) &&
    isCount(bundle.attestors_distinct) &&
    isCount(bundle.vouches_about_total) &&
    (bundle.newest_about_at === null || typeof bundle.newest_about_at === "string") &&
    isObject(byType) && Object.values(byType).every(isCount) &&
    isObject(byTier) && ["active", "established", "sector"].every((tier) => isCount(byTier[tier]))
  );
}

/**
 * A directory attestation. One-sided signed statement by one joined party about another.
 * The kind is `ripae-directory-attestation@v1`, distinct from the pre-existing confirm-mode
 * `ripae-attestation@v1` that Ripae uses when it seals on a party's behalf.
 */
export interface DirectoryAttestation {
  kind: "ripae-directory-attestation@v1";
  attestationId: string;
  attestor: string;
  subject: string;
  type: string;
  payload: Record<string, unknown>;
  aboutRecord: string | null;
  attestedAt: string;
  expiresAt: string | null;
  signed: { keyId: string; signature: string };
  /** `ripae` for the operator-sealed attestation (default), `external` for one signed under the attestor's own key list. */
  source?: "ripae" | "external";
  /** The attestor-keys URL fetched at ingest for an external attestation; null or omitted for a Ripae-sealed one. */
  keysUrl?: string | null;
}

export const ATTESTATION_CHECKS = ["shape", "signature", "keys"] as const;
export type AttestationCheck = (typeof ATTESTATION_CHECKS)[number];

export interface AttestationVerdict {
  valid: boolean;
  checks: Record<AttestationCheck, boolean>;
  failed: AttestationCheck | null;
  notes: string[];
  unpinnedKeys: string[];
}

/**
 * Checks a directory attestation against a set of keys. The three checks are: `shape` (the kind, the
 * two party namespaces, the distinct-parties invariant, and the signed field are present), `signature`
 * (ed25519 over `canonicalJson(attestation without signed)` under the key whose hash is
 * `signed.keyId`), and `keys` (when `pinnedKeys` is passed, the signing key must be in the list).
 *
 * The attestor's identity is the *party namespace* in the signed body; the signature's key is the
 * sealing operator's key (Ripae in v1), or — for an external attestation — one of the
 * attestor's own keys fetched from its `.well-known/ripae/attestor-keys.json`.
 *
 * When `externalKeysResolver` is passed, an attestation whose `source === "external"` is verified
 * against the resolver's return value (the attestor's pinned key list). An attestation with no
 * `source` or `source === "ripae"` continues to verify against the `keys` argument.
 */
export function verifyAttestation(
  attestation: DirectoryAttestation | unknown,
  keys: readonly BundleKey[],
  options: { pinnedKeys?: readonly string[]; externalKeysResolver?: (attestor: string, keysUrl: string | null) => readonly BundleKey[] | undefined } = {},
): AttestationVerdict {
  const notes: string[] = [];
  const unpinnedKeys: string[] = [];
  const namespacePattern = /^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$/;

  const asFull = attestation as unknown as DirectoryAttestation;
  const shape =
    isObject(attestation) &&
    (attestation as { kind?: unknown }).kind === "ripae-directory-attestation@v1" &&
    typeof asFull.attestationId === "string" && asFull.attestationId.length > 0 &&
    typeof asFull.attestor === "string" && namespacePattern.test(asFull.attestor) &&
    typeof asFull.subject === "string" && namespacePattern.test(asFull.subject) &&
    asFull.attestor !== asFull.subject &&
    typeof asFull.type === "string" && asFull.type.length > 0 &&
    typeof asFull.attestedAt === "string" && asFull.attestedAt.length > 0 &&
    isObject(asFull.signed) &&
    typeof asFull.signed.keyId === "string" &&
    typeof asFull.signed.signature === "string";
  if (!shape) notes.push("The attestation is not a Ripae directory attestation in the expected shape.");

  // Pick the key list by source. Default and `ripae` → Ripae's keys. `external` → the
  // attestor's key list from the resolver. A reader that does not pass a resolver and tries to verify
  // an external attestation will fail the signature check for lack of a matching key.
  const external = shape && asFull.source === "external";
  const resolver = options.externalKeysResolver;
  const sourceKeys: readonly BundleKey[] = external
    ? (resolver ? (resolver(asFull.attestor, asFull.keysUrl ?? null) ?? []) : [])
    : keys;
  const known = sourceKeys.filter((entry) => isObject(entry) && typeof entry.keyId === "string" && typeof entry.publicKey === "string" && sha256(entry.publicKey) === entry.keyId);
  const key = shape ? known.find((entry) => entry.keyId === asFull.signed.keyId) : undefined;
  // The signature is over the canonical JSON of the attestation body minus `signed`. The optional
  // `source` and `keysUrl` fields are NOT part of the signed body: a pinned reader resolves source
  // from how it fetched the attestation, not from the signed body, so the signature stays stable.
  const { signed: _signed, source: _source, keysUrl: _keysUrl, ...unsigned } = (attestation ?? {}) as DirectoryAttestation;
  const signature = shape && key !== undefined && ed25519Holds(key.publicKey, canonicalJson(unsigned), asFull.signed.signature);
  if (shape && !signature) notes.push(key === undefined ? `No key with id ${asFull.signed.keyId} was given.` : "The signature does not verify under the key the attestation names.");

  let keysOk = true;
  if (options.pinnedKeys !== undefined && options.pinnedKeys.length > 0 && shape) {
    const pinnedById = new Map(options.pinnedKeys.map((publicKey) => [sha256(publicKey), publicKey]));
    keysOk = pinnedById.has(asFull.signed.keyId);
    if (!keysOk) {
      unpinnedKeys.push(asFull.signed.keyId);
      notes.push(`The signing key ${asFull.signed.keyId} is not in the pinned list.`);
    }
  }

  const checks: Record<AttestationCheck, boolean> = { shape, signature, keys: keysOk };
  const failed = ATTESTATION_CHECKS.find((check) => !checks[check]) ?? null;
  return { valid: failed === null, checks, failed, notes, unpinnedKeys };
}

export interface Disclosure {
  path: string;
  value: unknown;
  salt: string;
}

/**
 * Selective disclosure. Someone shows one committed field's value and salt. It holds when the bundle verifies,
 * carries the claims' content, and all parties committed to exactly that value at that path.
 */
export function verifyDisclosure(
  bundle: RecordBundle,
  disclosure: Disclosure,
  options: { pinnedKeys?: readonly string[]; profile?: MatchProfile } = {},
): { holds: boolean; reason: string | null; profile: "pinned" | "from_bundle" } {
  const refuse = (reason: string) => ({ holds: false, reason, profile: options.profile ? ("pinned" as const) : ("from_bundle" as const) });
  const verdict = verifyBundle(bundle, options.pinnedKeys ? { pinnedKeys: options.pinnedKeys } : {});
  if (!verdict.valid) return refuse(`bundle: ${verdict.failed}`);
  // The profile in a bundle is not under the seal. It must at least be the one the sealed record names, and a verifier
  // that holds the deal type's own profile passes it in `options.profile`, which is then the only rule used. F56.
  const named = bundle.record as { profileId?: unknown; profileVersion?: unknown } | undefined;
  const profile = options.profile ?? bundle.profile;
  if (profile && named && (profile.id !== named.profileId || profile.version !== named.profileVersion)) return refuse("the profile is not the one the record was sealed under");
  const field = profile?.fields.find((entry) => entry.path === disclosure.path);
  if (!field) return refuse("no such field in the deal type");
  const claims = bundle.claims ?? [];
  if ((claims.length !== 2 && claims.length !== 3) || claims.some((claim) => !isObject(claim.content))) return refuse("the bundle does not carry the committed content");
  const commitments = claims.map((claim) => valueAt(claim.content as Record<string, unknown>, disclosure.path));
  if (commitments.some((commitment) => commitment !== commitments[0])) return refuse("the sides did not commit the same value");
  if (!disclosureHolds({ field, value: disclosure.value, salt: disclosure.salt, commitment: commitments[0] })) return refuse("the value and salt do not give the recorded commitment");
  return { holds: true, reason: null, profile: options.profile ? "pinned" : "from_bundle" };
}

function valueAt(content: Record<string, unknown>, path: string): unknown {
  let current: unknown = content;
  for (const part of path.split(".")) {
    if (!isObject(current) || !Object.hasOwn(current, part)) return undefined;
    current = current[part];
  }
  return current;
}

function signatureHolds(
  record: Record<string, unknown>,
  signature: Record<string, unknown>,
  parties: string[],
  keyFor: (keyId: unknown) => BundleKey | undefined,
): { ok: boolean; key?: string } {
  const { publicKey, keyId, contentHash, assurance } = signature;
  if (typeof publicKey !== "string" || typeof contentHash !== "string" || typeof signature.signature !== "string") return { ok: false };
  if (sha256(publicKey) !== keyId) return { ok: false };
  if (assurance === undefined) return { ok: algorithmHolds(signature.algorithm, publicKey, contentHash, signature.signature) };
  const signed = signature.signed;
  if (!isObject(signed) || typeof signature.party !== "string" || !parties.includes(signature.party)) return { ok: false };
  const common = signed.dealId === record.instructionId && signed.party === signature.party && signed.contentHash === contentHash;
  if (assurance === "agent_signed") {
    const shape = ["ripae-claim@v1", PREVIOUS_KINDS.claim].some(
      (kind) => canonicalJson(signed) === canonicalJson({ kind, dealId: signed.dealId, party: signed.party, contentHash: signed.contentHash }),
    );
    return { ok: common && shape && algorithmHolds(signature.algorithm, publicKey, canonicalJson(signed), signature.signature) };
  }
  if (ATTESTED.has(String(assurance))) {
    const shape = ["ripae-attestation@v1", PREVIOUS_KINDS.attestation].some(
      (kind) =>
        canonicalJson(signed) ===
        canonicalJson({ kind, dealId: signed.dealId, party: signed.party, agentId: signed.agentId, contentHash: signed.contentHash, channel: signed.channel }),
    );
    const ripae = keyFor(keyId);
    return { ok: common && shape && signed.agentId === signature.agentId && ripae?.publicKey === publicKey && algorithmHolds(signature.algorithm, publicKey, canonicalJson(signed), signature.signature), key: publicKey };
  }
  return { ok: false };
}

function toClaim(claim: Record<string, unknown>, index: number): ConfirmClaim {
  return {
    id: `shown-${index}`,
    party: String(claim.party),
    counterparty: "",
    role: index === 0 ? "side_a" : index === 1 ? "side_b" : "side_c",
    contentMode: "full",
    content: claim.content as Record<string, unknown>,
    contentHash: String(claim.contentHash),
    supersedes: null,
    position: index,
  };
}

function isObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}
