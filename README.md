# @ripae/verify

Checks a Ripae record offline. No network, no Ripae account, no fee.

Ripae records deals two companies' agents already agreed, or three for a deal type with three sides, such as escrow. All parties confirm the same terms, and Ripae seals the record into a public ledger. A record bundle is everything needed to check one record: the ledger entry, Ripae's seal, all parties' confirmations, the proof that the entry is in the ledger, and a signed checkpoint. A record shows all parties confirmed the same terms at a time. It is not legal advice and not proof a contract is valid.

## Check a bundle

```sh
npx @ripae/verify bundle.json --keys https://record.ripae.ai/.well-known/ripae/keys.json
```

It runs seven checks (`entry`, `seal`, `signatures`, `content`, `inclusion`, `checkpoint`, `keys`), prints each, and exits 0 only when all hold. `--keys` pins Ripae's published keys from a file or URL; without it, every check but `keys` still runs against the keys inside the bundle, and nothing touches the network. `--disclose disclosure.json` also checks one field a company chose to show you (`{ "path", "value", "salt" }`) against a committed record.

Ask either company for the bundle. A company exports it with `ripae_export_record`. To check one in a browser instead, paste it into https://ripae.ai/verify.

## In code

```ts
import { verifyBundle } from "@ripae/verify";

const verdict = verifyBundle(bundle, { pinnedKeys });
// verdict.valid, verdict.checks, verdict.failed, verdict.notes
```

Also exported: `verifyDisclosure` (one shown field), `verifyConsistency` (a later ledger checkpoint keeps every earlier entry), `verifyAgentCard` (Ripae's signed A2A card), `verifyOffer` and `checkFit` (credit offers, on the sandbox), and `verifyReputation` (the directory's signed predicate bundle for one party; three checks: `shape`, `signature`, `keys`). The CLI detects a reputation bundle by its `kind` and runs those three checks with `--keys` from the same `/.well-known/ripae/keys.json`.

The record format is at https://record.ripae.ai/record-format.md.

## License

Apache-2.0.

## Three-sided records

Version 0.3.0 checks records with three signatures (`escrow`, `guaranteed_loan`). Earlier versions answer that a three-party bundle's signatures do not hold: they fail closed. Two-party records verify the same in every version.

Version 0.4.0 lets a template mark a list item `normalized_text`, which ignores capitals and outer spaces. Earlier versions compare such an item exactly, so they fail the content check of a record whose sides differ only that way.

Version 0.5.0 adds `verifyReputation` and CLI support for the directory's signed predicate bundle.

Version 0.7.0 adds `verifyAttestation` for the Phase 2 directory attestation (`ripae-directory-attestation@v1`). Three checks: `shape` (kind, attestor and subject are distinct legal namespaces, signed field present), `signature` (ed25519 over `canonicalJson(attestation without signed)`), and `keys` (when `pinnedKeys` is passed, the signing key must be in the list).

Version 0.8.0 adds the `externalKeysResolver` option to `verifyAttestation`, for federated attestations signed under the attestor's own key list. An attestation whose `source === "external"` is verified against the key list the resolver returns for the attestor (typically fetched from `https://<attestor-domain>/.well-known/ripae/attestor-keys.json` and pinned locally). The optional `source` and `keysUrl` fields are not part of the signed body, so the signature of an external attestation stays stable regardless of how a reader labels it.

Version 0.9.0 lets `verifyReputation` and the CLI accept `ripae-reputation@v2`: every v1 field plus counts of live attestations about the party. `shape` also requires the v2 counts to be well formed. Versions 0.5.0 to 0.8.x fail a v2 bundle at `shape`, because they accept only `ripae-reputation@v1`. Versions before 0.5.0 do not verify reputation bundles at all.

Version 0.9.2 depends on zod 4.6.7, which fixes the memory-exhaustion advisory GHSA-mrhx-c7xc-m3w5 that affects zod before 4.6.6. Nothing it checks or prints changes.

Version 0.9.1 requires a reputation bundle's `definitions` to be the version its `kind` pins: `ripae-reputation-definitions@v1` for v1 and `@v2` for v2. 0.9.0 accepted any `ripae-reputation-definitions@v…` value. A bundle Ripae signs always pairs them, so only a malformed bundle is affected.

## This repository

This is the source of `@ripae/verify` exactly as it is published to npm: every file the package runs, and the tests that check them. It is copied from Ripae's main repository on each change, so a pull request here is read but not merged directly; open an issue, or send the change and it will be made at the source.

Each version is built from this repository by GitHub Actions, with npm provenance, and staged on npm until a maintainer approves it with two-factor authentication. To check that the package you installed was built from a commit here:

```sh
npm audit signatures
```

Or open the package on npmjs.com, where the provenance panel links the version to its commit and build in https://github.com/ripae-bos/verify.
