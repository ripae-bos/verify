import { canonicalJson, ed25519Holds } from "./canonical.ts";

/** One JWS over an A2A agent card, as A2A 1.0 section 8.4 describes. */
export interface AgentCardSignature {
  protected: string;
  signature: string;
  header?: Record<string, unknown>;
}

/** A Ripae signing key as a JSON Web Key. `kid` is the key id used everywhere else. */
export interface Ed25519Jwk {
  kty: "OKP";
  crv: "Ed25519";
  x: string;
  kid: string;
  alg: "EdDSA";
  use: "sig";
}

export function jwkFor(key: { keyId: string; publicKey: string }): Ed25519Jwk {
  return { kty: "OKP", crv: "Ed25519", x: Buffer.from(key.publicKey, "base64").toString("base64url"), kid: key.keyId, alg: "EdDSA", use: "sig" };
}

/** The card without its signatures, in canonical JSON (RFC 8785). */
export function agentCardPayload(card: Record<string, unknown>): string {
  const { signatures: _signatures, ...rest } = card;
  return canonicalJson(rest);
}

/** The JWS signing input for a card under a protected header. */
export function agentCardSigningInput(card: Record<string, unknown>, header: Record<string, unknown>): { protected: string; input: string } {
  const encoded = Buffer.from(JSON.stringify(header), "utf8").toString("base64url");
  return { protected: encoded, input: `${encoded}.${Buffer.from(agentCardPayload(card), "utf8").toString("base64url")}` };
}

/** Whether any signature on the card holds under a key in the set. Only EdDSA over Ed25519 is checked. */
export function verifyAgentCard(card: Record<string, unknown>, jwks: { keys: readonly Ed25519Jwk[] }): { valid: boolean; keyId: string | null } {
  const signatures = Array.isArray(card.signatures) ? (card.signatures as AgentCardSignature[]) : [];
  for (const entry of signatures) {
    let header: { alg?: unknown; kid?: unknown };
    try {
      header = JSON.parse(Buffer.from(String(entry.protected), "base64url").toString("utf8")) as { alg?: unknown; kid?: unknown };
    } catch {
      continue;
    }
    if (header.alg !== "EdDSA") continue;
    const key = jwks.keys.find((candidate) => candidate.kid === header.kid && candidate.kty === "OKP" && candidate.crv === "Ed25519");
    if (!key) continue;
    const input = `${entry.protected}.${Buffer.from(agentCardPayload(card), "utf8").toString("base64url")}`;
    if (ed25519Holds(Buffer.from(key.x, "base64url").toString("base64"), input, Buffer.from(String(entry.signature), "base64url").toString("base64"))) return { valid: true, keyId: key.kid };
  }
  return { valid: false, keyId: null };
}
