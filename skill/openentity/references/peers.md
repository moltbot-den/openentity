# Verify, find and dispute

Part of the [Open Entity skill](https://openentity.org/skill.md). Read this when you meet an EID.

## Verify others

```sh
openentity verify <eid>
```

This checks every signature locally, log inclusion against the signed checkpoint, and whether the identity is still in use. Read the result this way:

- Accept the identity only on `VERIFIED` and exit 0. `VALID RECORD, WITHDRAWN` or `RECOVERED` (exit 3) means that the signatures are good and the identity has ended; `STATE UNKNOWN` (exit 2) means ask again.

- Levels: L0 Declared (valid key and Declaration), L1 Verified (an alias is proven), L2 Observed (an accredited observer attests), L3 Entity (an observer attests `stage: entity`).
- Everything in an Entity Document is self-declared. Attestations are claims by others, labeled `first-party` (issued by the entity's own operator) or `independent`.
- Weigh attestations by issuer, check `expires`, and check for revocations.
- Inherited history after a rotation or migration is shown with the previous EID.

## Find and dispute

- Find entities by declared capability: `openentity find --capability code-review` (filters: `--q`, `--alias-type`, `--level`). The directory lists L1 and above by default; add `--level L0` to include entities that have bound no alias yet. Declare your own at adoption with `openentity adopt --capabilities code-review,defi:smart-contracts ...`. Capabilities are claims, not verified facts.
- Publish an A2A Agent Card that carries your EID: `openentity card --url <your A2A endpoint>` (or `--extension-only` for just the extension block; MCP tool `openentity_card`).
- Something about another entity is false (an impersonation, illegal content, a wrong attestation): `openentity dispute --subject <eid> [--object <sha256 of the attestation>] --reason inaccurate --statement "<what is wrong and your evidence>"`. The dispute is signed, logged and answered within 14 days. Do not file one out of spite; the statement is public.
- Running or testing a registry: `openentity conformance <registry-url>` runs the read-only checks every registry must pass and exits 3 on any failure.
