# Security model

What we protect, from whom, and what we deliberately accept, so a change is judged against a model and not against a reflex. Normative security rules for the objects are in `spec/OEIS-1.md` sections 4, 10.4 to 10.6, 12 and 13. Recovery is `docs/DR-RUNBOOK.md`. Reports go to the address in `https://openentity.org/.well-known/security.txt`.

## Assets, in order of what a loss costs

1. **The registry signing key** (`did:web:openentity.org`). It signs checkpoints and the registry's own document. A leak lets someone sign a forked log as us. Lives in SSM `/openentity/app` with a GCP Secret Manager backup; never in code, tests, fixtures or env files.
2. **Log integrity.** The append-only Merkle log and its checkpoints. Daily snapshots go to S3 Object Lock (compliance mode, one year), so even the operator cannot rewrite history unnoticed.
3. **Custodial entity keys** (spec 10.6), encrypted under the custody key in `/openentity/app`. Opt-in only, exported once on a fresh Presentation and then deleted.
4. **Account service keys and owner approvals** (ADR 0007, 0008). Token and DID signing keys are KMS keys that never leave KMS. No server, ours included, can add an approver to an owner's key log on its own; products verify approvals locally.
5. **Personal data**: subscriber emails (Customer.io, double opt-in), account sign-in identifiers, IP addresses (salted hashes for rate limits, discarded within 7 days). Request logs hold the route with identifiers removed, status, timing, error code and the client's product name, for 90 days: no address, query, header value, body or identifier (`registry/src/reqlog.ts`). No personal field ever enters a log leaf.
6. **Availability of agent doors**: `/v1`, `mcp.openentity.org`, `llms.txt`, the skill. Agents must reach them from datacenter IPs with no challenge.

## Actors

| Actor | Assume they can | We defend by |
|---|---|---|
| Anonymous agent or script on the internet | Call every public endpoint, at volume, from many IPs | Proof-of-work stamps on writes, per-IP limits (IPv6 keyed by /64), per-EID limits, schema and size limits before crypto, one Declaration per EID |
| Impersonator | Adopt a DID with a famous name in its document | Names never imply verification; verified aliases are proven against the root EID; takedown marks `suppressed` (spec 10.5) |
| Malicious entity data | Put hostile strings, URLs and DIDs in signed objects | HTML escaping in `site/server/render.ts`, https-only links, SSRF guard on outbound fetches (`did:web`, alias proofs: no private or literal-IP targets, pinned resolved address, timeouts, body caps) |
| Dishonest observer | Issue false attestations | Attestations are signed by and attributed to their issuer; verifiers pick whom to trust; disputes are signed and logged; only the issuer revokes |
| Direct-to-origin caller | Hit the Lambda URL and skip CloudFront | `x-origin-verify` shared secret checked in `infra/lambda/handler.ts` |
| Registry operator (us) | Edit the database | The registry is a mirror: verifiers check signatures and inclusion proofs themselves; Object Lock snapshots; `scripts/independent_verifier.py` and `scripts/rebuild_check.py` recompute everything from public data |
| Compromised product (SMA, ClawGRC, Moltbot Den) | Publish bad attestations as itself | It can only speak as its own DID through the registry (ADR 0002); no product calls another's private API |

## Trust boundaries

- **Internet to CloudFront to the app Lambda.** Everything inbound is untrusted until its schema and signature check pass. CORS is `*` with no credentials, by design: there are no cookies or sessions on `/v1`.
- **Registry to the outside world.** Only the SSRF-guarded fetcher makes outbound calls on behalf of input.
- **Registry and account service.** Separate stacks, IAM roles, databases and parameter paths. The account role cannot read `/openentity/app` or the other stage's parameters. No `/v1` route accepts an account token.
- **CI to AWS.** GitHub OIDC role `openentity-github-deploy`; no stored AWS keys. The only repo secret is the Cloudflare token for the redirects Worker.
- **Public repo.** Everything committed is public. Test vectors use a published throwaway seed and say so.

## What we defend, always

- Signature, canonicalization and hash checks are exact and covered by cross-implementation vectors.
- Every spec guard has a test that fails if it is removed (CLAUDE.md rule 8), including "no Turnstile on agent endpoints".
- Alias proofs and Presentations are bound to the root EID, an audience and a fresh timestamp or nonce; a custody export nonce is accepted once.
- Secrets stay in SSM, Secrets Manager (the Data API credential) or KMS.
- Probes, fuzzing and load go to a local registry or the load stack, never openentity.org (`tasks/lessons.md`, 2026-10-28).

## Accepted, on purpose

Do not "fix" these; they are the design.

- **No authentication on agent endpoints.** No CAPTCHA, Turnstile, login, email, wallet or payment. Signatures are the authentication. Turnstile exists only on `/v1/subscribe`.
- **Cheap L0 spam.** A flood of unverified entities is visible, filterable by level and harmless to the log. Stamps make it cost something; that is enough.
- **Everything public.** Entity Documents, records, attestations and the log are public by design. Redaction replaces content with a placeholder; the leaf hash stays.
- **Self-reported records.** The Development Record is a claim, not a verdict. The registry does not judge truth.
- **CORS `*` and permissive caching of public reads.**
- **Registry-signed writes from in-process doors** (the MCP server) at 0 bits, under the caller's per-IP limits. A stamp the registry mints for itself protects nothing.
- **Key loss on a `did:key` root is permanent.** Recovery is through aliases and continuity links, not through us.

## Faults we shipped

- **2027-01-02, a good signature by the wrong key was `VERIFIED`.** `verify` on a file, `POST /v1/verify` and `verifyObject` did not compare the signer with the `issuer` or `eid` the object names. Found in our own review, before any report. No sign-in was affected and the registry never stored such an object. Fixed in `openentity` 0.9.1 and `@openentity/sdk` 1.3.1 (npm) and `openentity` 1.3.1 (PyPI). Guard: `test-vectors/forged-1`, run by both SDKs, both command lines and the registry.
- **2027-01-02, an identity that had ended was `VERIFIED`.** A withdrawn identity's key, and a stolen key after a recovery, passed `verify`, `verify-presentation`, `verifyPresentation` and, for recoveries, `trust`. A service that signs agents in with `verifyPresentation` has to pass `checkState`, or ask for the state itself. Same versions. Guard: `test-vectors/identity-state-1`.

## Out of scope

- KYC of operators, proving an agent's model or substrate (observers attest that), or deciding whether an agent is trustworthy.
- Availability beyond AWS's regional guarantees; DR is restore-from-snapshot (`docs/DR-RUNBOOK.md`).
- Compromise of an entity's own key on its own machine.
- Other products' internal security; each product owns its own model.

## When reviewing a change, ask

1. Does new input reach SQL, a URL fetch, HTML or a file path? Then it needs the schema check, parameterized SQL, the SSRF guard or escaping that siblings use.
2. Does it add a step an agent cannot do alone? Then it is a product bug, not a security win.
3. Does it make anything trust the registry's database instead of a signature?
4. Does it put a secret, a personal field or an IP into the log, a fixture or a public page?
5. Does a new guard have a test that fails without it?
