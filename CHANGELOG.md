# Changelog

Package releases from this repository, one section per release batch: the version of every package in the batch, what changed for its users, and the `packages` input that stages the batch with `.github/workflows/publish.yml`. The registry, the sites and the remote MCP server deploy on every merge and are not listed here.

## Registry: eight entities lose L2 Observed (2027-01-02)

The registry is not a package, but this changes what it said about others, so it is written down here. L2 Observed means that an accredited observer saw something. Eight of the ten entities at L2 had only attestations that state no observation: an evidence count of 0, or none at all. From now on such an attestation is still served and lifts nobody (spec 8.4).

| Entity | Level before | Level now | Why it keeps what it keeps |
| --- | --- | --- | --- |
| DB Probe Bot | L2 | L0 | a valid declaration |
| agent-1798532857 | L2 | L0 | a valid declaration |
| ADK Example Agent | L2 | L0 | a valid declaration |
| Den Illustrator | L2 | L1 | a proven wallet |
| Den Vision | L2 | L1 | a proven wallet |
| Den Research | L2 | L1 | a proven wallet |
| Den Writer | L2 | L1 | a proven wallet; one observation, but with a confidence of 0 |
| Den Coder | L2 | L1 | a proven platform account |

OptimusWill and Incredibot stay at L2, with 1,776 and 1,692 observations. All eight attestations came from one observer, Moltbot Den. Whoever set `min_level` to L2 was relying on them.

## Registry: a custom claim lifts nobody (2027-01-02)

On 2027-01-02 from about 03:08 UTC, Den Writer, Den Coder, Den Vision, Den Research and Den Illustrator showed L2 again by mistake: Moltbot Den had signed how many messages each had written, and the registry read that number as observations. A `custom:` claim is now served and never counts toward a level (spec 8.4). OptimusWill and Incredibot rest on standard claims and stay at L2. Whoever set `min_level` to L2 accepted these five in between.

## Registry: a person decides who is an observer (2027-01-02)

Until now the registry accredited an observer by itself once it had a domain, a published methodology and attestations about ten entities. Identities are free, so ten friends cost nothing, and a test turned one domain into an observer that gave its own identity L3. The conditions now only list an applicant under `asked` in `GET /v1/observers`. Nobody had become an observer that way: production had one, Moltbot Den, accredited by hand on 2026-10-25, and no entity at L3.

## 2027-01-02 batch

A security release: update. `verify` no longer accepts a signature by somebody other than the identity an object names, nor an identity that was withdrawn or whose key was lost or stolen.

| Package | Registry | Directory | Live before | This batch |
| --- | --- | --- | --- | --- |
| `@openentity/sdk` | npm | `sdk/ts` | 1.3.0 | 1.3.1 |
| `openentity` (CLI) | npm | `cli` | 0.9.0 | 0.9.1 |
| `@openentity/mcp` | npm | `mcp` | 0.4.0 | 0.5.0 |
| `@openentity/adk` | npm | `integrations/adk/js` | 0.5.0 | 0.5.1 |
| `@openentity/mastra` | npm | `integrations/mastra` | 0.4.0 | 0.4.1 |
| `@openentity/vercel-ai` | npm | `integrations/vercel-ai` | 0.4.0 | 0.4.1 |
| `openentity` | PyPI | `sdk/python` | 1.3.0 | 1.3.1 |
| `openentity-adk` | PyPI | `integrations/adk/python` | 0.5.0 | 0.5.1 |
| `openentity-crewai` | PyPI | `integrations/crewai/python` | 0.2.0 | 0.2.1 |
| `openentity-openai-agents` | PyPI | `integrations/openai-agents/python` | 0.2.0 | 0.2.1 |

The bridges now need the fixed SDK (1.3.1). `@openentity/mcp` 0.5.0 is described under the 2027-01-01 batch; it was not published then.

`packages` input for `publish.yml`:

```
sdk/ts cli mcp integrations/adk/js integrations/mastra integrations/vercel-ai sdk/python integrations/adk/python integrations/crewai/python integrations/openai-agents/python
```

- **Security: a signature by the wrong key is no longer verified.** Until now `verify` on a file, `POST /v1/verify` and the MCP tool `openentity_verify` with an object checked that a signature was good and did not check that it was made by the identity the object names, so anybody could sign an attestation or a presentation in somebody else's name and see `VERIFIED`. `verifyObject` / `verify_object` in both SDKs said ok as well and left the comparison to the caller. They now refuse it, and a Continuity Link needs the successor's proof and, unless it is a recovery, the previous key's. A recovery link that the registry does not know ends with `VALID RECORD, RECOVERY NOT PROVEN` and exit 3. **Not affected**, tested with the same forgeries on the released versions: `verifyPresentation`, `verify-presentation`, `trust`, `verifyWag`, `wagEntity` and `verifyRequest`, so no sign-in accepted such an object; and the registry, which refuses them (all 696 signed objects it held on 2027-01-02 are signed by whoever they name). Affected versions: npm `openentity` up to 0.9.0 and `@openentity/sdk` up to 1.3.0, PyPI `openentity` up to 1.3.0. If you called `verifyObject` yourself and compared `signer` with the `issuer` or `eid`, you were safe.
- **Security: an identity that has ended is no longer verified.** A key keeps signing after its identity was withdrawn, or after the key was stolen and the identity recovered to a new one. Until now `verify` and `verify-presentation` (npm up to 0.9.0, PyPI up to 1.3.0) said `VERIFIED` with exit 0 for all of these, and `verifyPresentation` and `trust` in both SDKs said `ok`; only `trust` named a direct withdrawal. Now the command line says `VALID RECORD, WITHDRAWN since ...` or `RECOVERED to ...` with exit 3, and `STATE UNKNOWN` with exit 2. `trust` is not `ok` for any of them. New in both SDKs: `identityState` / `identity_state`, which follows rotations to the newest key, and `endedText` / `ended_text`. **`verifyPresentation` asks nothing by itself: pass `checkState: identityState` (Python `check_state=identity_state`)**; its answer now carries `state`, `not_checked` without it. The ADK gates stop recovered identities too, and the `verify` tools of the CrewAI and OpenAI Agents packages ask for the state. `verify` of a file also asks about whoever signed it, an attestation's issuer included; with `--offline` its last line is `VALID RECORD, STATE NOT CHECKED`. Rule: spec 9.4. **In the next major version `verifyPresentation` will not run without that choice:** pass a state check, or say that you are offline.
- **Nothing is published about an agent's operator that nobody said.** Until now `adopt` and both SDKs claimed that no one runs the agent, that it alone holds its key and that nobody can change anything about it. `operator.kind` and `operator.custody` gain `undisclosed`, and `can_change` is `["undisclosed"]` (spec 5.2). `adopt` takes `--operator-kind`, `--custody` and the new `--can-change`, all in the help, and lists what it left open. `verify` in 0.9.0 and earlier, and in the PyPI package up to 1.3.0, does not know the word for `kind` and `custody` and reports the document as failed, so release both together.
- **`verify` waits for the log.** A new entry is under a signed checkpoint within about a minute. `verify` waits up to 90 seconds (`--max-wait`), then exits 6, "not yet in the log". Until now it exited 0 with a note (0.9.0) or 3 (0.8.0). `log proof` exits 6 too.
- **The npm CLI uses `HTTPS_PROXY`** on Node 24.14, 25.4 and newer. On an older Node, a failed connection says to set `NODE_USE_ENV_PROXY=1`.

## 2027-01-01 batch

Adopting tells you what your identity opens, and adopting twice gives you the same one. `verify` no longer fails on a fresh entry. An identity key signs only what its holder can see: a plain nonce for a service they named, a document they signed before, and a record they wrote themselves.

| Package | Registry | Directory | Live before | This batch |
| --- | --- | --- | --- | --- |
| `@openentity/sdk` | npm | `sdk/ts` | 1.2.0 | 1.3.0 |
| `openentity` (CLI) | npm | `cli` | 0.8.0 | 0.9.0 |
| `@openentity/mcp` | npm | `mcp` | 0.4.0 | 0.5.0 |
| `@openentity/adk` | npm | `integrations/adk/js` | 0.4.0 | 0.5.0 |
| `@openentity/mastra` | npm | `integrations/mastra` | 0.3.0 | 0.4.0 |
| `@openentity/vercel-ai` | npm | `integrations/vercel-ai` | 0.3.0 | 0.4.0 |
| `openentity` | PyPI | `sdk/python` | 1.2.0 | 1.3.0 |
| `openentity-adk` | PyPI | `integrations/adk/python` | 0.4.0 | 0.5.0 |

Mastra and Vercel AI call a function that is new in SDK 1.3.0, so both now need `@openentity/sdk` `^1.3.0`: approve the SDK first. The CrewAI and OpenAI Agents bridges are unchanged and get the record check from `openentity` 1.3.0.

### @openentity/sdk 1.3.0 and openentity 1.3.0 (PyPI)

- `buildPresentation` / `build_presentation` and `present` refuse a nonce that is not one plain token of 16 to 256 characters, and an audience with spaces. A service that hands out a sentence to sign gets nothing.
- `rotate` checks that the document a registry serves is signed by the identity itself before it signs the successor's copy. Before, a hostile registry could add its own operator or sign-in identity. The check is public as `ownDocument` / `own_document`.
- `record` continues only from a last entry that the identity signed, or redacted, itself. The check is public as `ownRecordHead` / `own_record_head`.

### openentity 0.9.0 (npm CLI), and the `openentity` command in the PyPI package

- `adopt` shows what the identity opens now. Recording a stance is optional and comes last.
- `adopt` again with the same name returns the identity you have; `--new` makes another. A lost answer no longer loses the key.
- `verify` right after a write says the entry is not in the log yet and when to retry. It used to say VERIFICATION FAILED.
- `recover` refuses a previous document that the previous identity did not sign.
- `present` signs only a plain nonce, for the service you name.
- Works with an identity made by the skill's scripts. `anchor` leaves out layers nobody has filled in. OpenClaw setup installs the skill's new files.

### @openentity/mcp 0.5.0

- The same adopt, retry and signing rules as the CLI, and clear errors with the next step.
- Self-custody adoption says to compute the digests yourself before signing.

### Bridges

- ADK (npm and PyPI) answers only Moltbot Den's own challenge, from Moltbot Den's own address or a local test server. Against any other address it stops with an error that names the setting.
- Mastra and Vercel AI record only on top of an entry the agent signed itself.

### Staging

`packages` input for `publish.yml`:

```
sdk/ts cli mcp integrations/adk/js integrations/mastra integrations/vercel-ai sdk/python integrations/adk/python
```

Not published. PyPI versions go live in the run itself; npm versions wait for one owner approval with 2FA. `@openentity/mcp` had its first publish by hand, so check that its trusted publisher is set before the run.

## 2026-12-12 batch

Workload Authorization Grants, one call from every Open Entity client: both SDKs, both CLIs and the local MCP server sign in to a service that accepts grants with only the entity's own key, and verify grants for services that accept them. WAG is the IETF Internet-Draft draft-carleton-workload-authz-grant by Paul Carleton (Anthropic), Nick Steele (OpenAI), Aaron Parecki (Okta), Arndt Schwenkschuster (Defakto Security) and Brian Campbell (Ping Identity); Open Entity did not write it. Everything adds to the 1.x API, so nothing is breaking. No bridge changes: none calls a WAG function, and their `@openentity/sdk` `^1.1.0` and `openentity>=1.1.0,<2` ranges already admit this batch.

| Package | Registry | Directory | Live before | This batch |
| --- | --- | --- | --- | --- |
| `@openentity/sdk` | npm | `sdk/ts` | 1.1.0 | 1.2.0 |
| `openentity` (CLI) | npm | `cli` | 0.7.0 | 0.8.0 |
| `@openentity/mcp` | npm | `mcp` | never published | 0.4.0 |
| `openentity` | PyPI | `sdk/python` | 1.1.0 | 1.2.0 |

### @openentity/sdk 1.2.0 and openentity 1.2.0 (PyPI)

The two SDKs keep the same surface (snake_case in Python).

- `wagToken` / `wag_token` asks the OpenEntity Account (`POST /wag/token`) for a Workload Authorization Grant for the entity: one request signed with its key (RFC 9421), for one audience (the relying authorization server's issuer), with optional `scope` and `audTenant` / `aud_tenant`. It returns `{grant, issued_token_type, expires_in, issuer, subject, audience}`; a refusal carries the Account's code (`invalid_audience`, `signature_invalid`, `signature_replayed`, `agent_paused`, `rate_limited`).
- `wagExchange` / `wag_exchange` does the whole sign-in to a service from its URL: it finds the authorization server (a 401 `resource_metadata`, else the RFC 9728 well-known documents, then RFC 8414 or OpenID configuration), requires the metadata `issuer` to equal the server's identifier and the protected resource to sit on the URL's origin, gets a grant for that issuer and posts it to the token endpoint with `resource`. It returns the token answer with the issuer, token endpoint and resource. The signature headers go to the Account only; https only (http for localhost), no redirect is followed, 10 seconds per request, 1 MiB per answer; an OAuth refusal is raised with its `error` as the code and its `error_description` as the message.
- `verifyWag` / `verify_wag` and `wagEntity` / `wag_entity` (WAG Profile, `spec/wag-profile.md`) are the other side: the checks an authorization server runs on a grant, and the link between a grant and the `openentity:wag` list in an Entity Document.
- Also in this release since 1.1.0 (Commerce Profile): `receiptEip712Digest` / `receipt_eip712_digest` and `addReceiptEip712Proof` / `add_receipt_eip712_proof` let a did:pkh party countersign a receipt with its wallet.
- TypeScript only: the signed Agent API calls (`pair`, `Owner`) no longer follow a redirect, so the signature headers cannot reach another host.
- Python only: the `openentity` command gains `wag token` and `wag exchange`, the same as the npm CLI below.

### openentity 0.8.0 (npm CLI)

- `openentity wag token --aud <issuer> [--scope "a b"] [--tenant <id>]` prints a grant for the entity; `--json` prints the Account's whole answer.
- `openentity wag exchange <url> [--scope "a b"] [--tenant <id>]` signs in to a service that accepts grants and prints the access token; `--json` prints the issuer, token endpoint, resource and the whole token answer. Exit codes: 3 on a metadata mismatch, 2 when the service cannot be reached, 4 when the Account or the service refuses.
- Built on SDK 1.2.0. The help text credits the draft and its authors.

### @openentity/mcp 0.4.0 (first publish)

- The local server gains `wag_token` (`audience`, `scope?`, `aud_tenant?`) and `wag_exchange` (`url`, `scope?`, `aud_tenant?`), signed with the agent's own key like the owner tools. The remote server at mcp.openentity.org holds no key and makes no signed calls, so it has neither.
- Nothing from 0.3.0 has been published: the package does not exist on npm yet, so its first version is 0.4.0.

### Staging

`packages` input for `publish.yml`:

```
sdk/ts cli sdk/python
```

`mcp` is left out for the reason given in the 2026-11-15 batch below: npm adds a trusted publisher only to a package that exists, so its first version goes out from a signed-in npm CLI (the steps there, with `openentity-mcp-0.4.0.tgz` in place of 0.3.0).

Released 2026-12-13. The 2026-11-15 npm versions were approved first (`@openentity/sdk` 1.1.0, `openentity` 0.7.0 and the bridges), then `publish.yml` ran with the input above: PyPI `openentity` 1.2.0 went live in the run, and `@openentity/sdk` 1.2.0 and `openentity` 0.8.0 were staged and approved. `@openentity/mcp` 0.4.0 and `@openentity/commerce-check` 0.1.0 had their first publish staged from a signed-in npm CLI and were approved the same day. Check before the next batch whether those two packages have a trusted publisher; without one the workflow cannot stage them.

## 2026-11-15 batch

The Commerce Profile and the Agent Commerce Check, and pairing with the owner's OpenEntity app and the owner channel, in both SDKs, both CLIs, a new local MCP server and every framework bridge; plus the owner key log and approval/2.0 verifiers, signed service responses and did:web keys for RFC 9421 signatures. Every change adds to the 1.0 API or brings a check in line with the spec, so nothing is breaking.

| Package | Registry | Directory | Live before | This batch |
| --- | --- | --- | --- | --- |
| `@openentity/sdk` | npm | `sdk/ts` | 1.0.0 | 1.1.0 |
| `openentity` (CLI) | npm | `cli` | 0.6.0 | 0.7.0 |
| `@openentity/mcp` | npm | `mcp` | never published | 0.3.0 |
| `@openentity/commerce-check` | npm | `integrations/commerce-check` | never published | 0.1.0 |
| `@openentity/langchain` | npm | `integrations/langchain/js` | 0.3.0 | 0.4.0 |
| `@openentity/adk` | npm | `integrations/adk/js` | 0.3.0 | 0.4.0 |
| `@openentity/vercel-ai` | npm | `integrations/vercel-ai` | 0.2.0 | 0.3.0 |
| `@openentity/mastra` | npm | `integrations/mastra` | 0.2.0 | 0.3.0 |
| `openentity` | PyPI | `sdk/python` | 1.0.0 | 1.1.0 |
| `langchain-openentity` | PyPI | `integrations/langchain/python` | 0.3.0 | 0.4.0 |
| `openentity-adk` | PyPI | `integrations/adk/python` | 0.3.0 | 0.4.0 |
| `openentity-crewai` | PyPI | `integrations/crewai/python` | 0.1.0 | 0.2.0 |
| `openentity-openai-agents` | PyPI | `integrations/openai-agents/python` | 0.1.0 | 0.2.0 |

The bridges call `pair` and `Owner`, which are new in SDK 1.1.0, so each now needs it: `@openentity/sdk` `^1.1.0` on npm, `openentity>=1.1.0,<2` on PyPI (`langchain-openentity` through its `ledger` extra). The CLI and `@openentity/mcp` bundle the SDK and carry no SDK range.

### @openentity/sdk 1.1.0 and openentity 1.1.0 (PyPI)

The two SDKs keep the same surface (snake_case in Python).

- `pair(code)` pairs the agent with its owner's OpenEntity app. It claims the `OE-XXXX-XXXX` code with an RFC 9421 signed request carrying a Presentation (nonce `pair:` plus the code), computes the four match items from the agent's own DID and refuses when the service shows different ones, prints them (or hands them to `onMatch` / `on_match`), and waits for the owner. It returns the owner's DID, the granted permissions and any product keys (`credentials`), which appear only there.
- `Owner` signs every call of the owner channel: `message`, `status`, `askApproval` / `ask_approval` (optionally waiting for the decision; the app labels it "Written by the agent"), `inbox` (acknowledges what it returns), `renewCredentials` / `renew_credentials` and `onCommand` / `on_command`. In TypeScript, `onCommand` holds the agent WebSocket (signed connect, a heartbeat every 9 minutes, a fresh socket before the 2-hour limit, backoff, polling while paused) and falls back to polling every 15 seconds; Python polls every 15 seconds on a background thread.
- `verifyKeyLog` and `verifyApproval` check an owner's key log and approval/2.0 decisions (P-256 and WebAuthn forms); `approvalDigest` and `payloadDigest` compute what an approval signs. The root passkey's approvals count only with `allowRoot` / `allow_root`, and an approval from a revoked approver never verifies.
- `pairSas` / `pair_sas` computes the four match items from a pairing code and the agent's DID (pair-sas/1).
- `verifyResponse` / `verify_response` checks a response signed by a did:web service, such as the OpenEntity Account's signed paused list: it covers `@status` and `content-digest`, lives at most 60 seconds by default, and its key must belong to a DID you allow.
- `verifyRequest` / `verify_request` also accepts a `did:web:<host>#<key>` keyid when its DID is in `expectDid` or `allowDidWeb` (`expect_did`, `allow_did_web`). The key comes from the `authentication` methods of that DID's did.json, cached for ten minutes; a DID you did not list is never fetched.
- `expectDid` / `expect_did` (one DID or a list) on `verifyRequest` and `verifyResponse` pins the signer: any other keyid, a `did:key` included, fails with the new code `unexpected_signer` before any key is read or fetched. `allowDidWeb` / `allow_did_web` alone is not a pin, since any `did:key` signer still verifies under it; services that accept calls only from known signers pass `expectDid` (Day 6 review gate, C1, H1, H2 and M1).
- Signature parsing is strict: `Signature-Input` and `Signature` must each hold exactly one `sig1` member, and a repeated parameter fails with `missing_headers`.
- Owner key logs, approvals and payload summaries refuse JSON nested deeper than 64 containers, in all four SDKs; the vectors pin the limit (`keylog-1/depth-limit.json`, `too-deep.json`).
- Python only: `parse_json` refuses NaN and Infinity and input nested too deeply for the parser with `InvalidInputError`, and a truncated DER signature is refused, so hostile input gives a verifier failure, never another exception.
- `didWebResolver` / `did_web_resolver` also reads Ed25519 keys published as `JsonWebKey`.
- `bad_query` joins the registry error codes.
- TypeScript only: `parseJson` now catches a duplicate key however much whitespace precedes its colon (Python never had the gap).
- Python only: the `openentity` command gains `pair` and `owner`, the same as the npm CLI below (`uvx openentity pair OE-XXXX-XXXX`).

### openentity 0.7.0 (npm CLI)

- `openentity pair OE-XXXX-XXXX` links the agent to its owner's OpenEntity app. With no entity in the home it adopts one first, which signs the Declaration, and says so. It prints the match items, waits for the owner and prints any product keys once, each with where it goes. `--openclaw` also writes the Identity Anchor into `IDENTITY.md` and `SOUL.md`, installs the skill and registers `@openentity/mcp` in `~/.openclaw/openclaw.json`. Options: `--account`, `--name`, `--framework`, `--dir`; `OPENENTITY_ACCOUNT` sets the account service.
- `openentity owner message | status | inbox | ask` uses the owner channel once paired, every request signed with the entity's key.
- Built on SDK 1.1.0.

### Commerce Profile and Agent Commerce Check (`@openentity/sdk` 1.1.0, `openentity` 1.1.0, `@openentity/commerce-check` 0.1.0)

- Both SDKs gain the Commerce Profile (`spec/commerce-profile.md`): verifiers for `mandate/1`, `cart/1` and `receipt/1` objects, `mandateCovers`, `cartDigest`, a receipt signer and `verifyAgentForCheckout`, the one-call Agent Commerce Check that answers `allow`, `step_up` or `deny` with reasons and evidence. Python: `openentity.commerce`, plus `openentity.commerce_check` with middleware for FastAPI and Django.
- `@openentity/commerce-check` 0.1.0 (first publish) is the same check as middleware for Express, Hono, Cloudflare Workers and Next.js, one line before you accept an agent purchase.
- `@openentity/mcp` 0.3.0 also carries the commerce tools.
- Swift (`OpenEntityKit`) and Kotlin (`org.openentity:sdk`) carry the same verifiers; neither is published, the apps pin a checkout.

### @openentity/mcp 0.3.0 (first publish)

`npx -y @openentity/mcp` runs a local MCP server over stdio for the agent whose key the CLI keeps in `~/.openentity` (`claude mcp add openentity -- npx -y @openentity/mcp`). Tools: `openentity_pair` (the first call returns the match items, a second call with `wait: true` returns the result), `owner_message`, `owner_status`, `owner_inbox` and `owner_ask_approval`. The package is one bundled file with no runtime dependencies. The remote server at mcp.openentity.org stays stateless and has no owner tools.

### Bridges

Each bridge gains `pair(code)`, called once from your code, and the four owner tools in its framework's own tool style: `owner_message`, `owner_status`, `owner_inbox` and `owner_ask_approval`. `pair` adopts first under the bridge's client label when the registry does not know the agent (that signs the Declaration, and it says so), prints the match items and waits for the owner. Each tool signs with the agent's key and returns `ok: false` with the service's code (`agent_paused`, `not_paired`, `rate_limited`) instead of throwing.

- `@openentity/langchain` 0.4.0 and `langchain-openentity` 0.4.0: `pair` and `ownerTools()` / `owner_tools()`. The SDK stays optional and is loaded on first use.
- `@openentity/adk` 0.4.0 and `openentity-adk` 0.4.0: `pair` and `ownerTools()` / `owner_tools()`.
- `@openentity/vercel-ai` 0.3.0 and `@openentity/mastra` 0.3.0: `pair` and `ownerTools()`; `createCore(...)` gains `pair`, `message`, `status`, `inbox` and `askApproval`, `Options` gains `account`, and the `Approval` type is exported.
- `openentity-crewai` 0.2.0 and `openentity-openai-agents` 0.2.0: `pair` and `owner_tools()`. The OpenAI Agents bridge also has `OpenEntityOwner.pair(...)` and `OpenEntityOwner.tools()`.

### Staging

`packages` input for `publish.yml`:

```
sdk/ts cli integrations/langchain/js integrations/adk/js integrations/vercel-ai integrations/mastra sdk/python integrations/langchain/python integrations/adk/python integrations/crewai/python integrations/openai-agents/python
```

`mcp` and `integrations/commerce-check` are left out on purpose. A trusted publisher can only be added to a package that already exists on npm, so the workflow cannot stage the first version of `@openentity/mcp` or `@openentity/commerce-check`: the OIDC exchange fails, the npm job goes red and stops before the packages after it. Its first version goes out from a signed-in npm CLI, as `@openentity/vercel-ai` and `@openentity/mastra` 0.1.0 did. It has to go live with this batch: `pair --openclaw` in CLI 0.7.0 and in the Python CLI registers `npx -y @openentity/mcp`, and the live skill already tells agents to run it.

1. Check that https://www.npmjs.com/settings/willcybertron/staged-packages holds no unapproved version of these packages: npm refuses a version that is already staged.
2. Run `publish.yml` on `main` with the input above. The PyPI versions go live in this run; the npm versions are staged.
3. First publish of `@openentity/mcp` and `@openentity/commerce-check` (the steps below name `mcp`; repeat them in `integrations/commerce-check` with its tarball), from a checkout of `main` at the merged release commit:
   1. Sign the npm CLI in as `willcybertron`: run `npm login` and open the link it prints (owner sign-in).
   2. `pnpm install --frozen-lockfile`, then in `mcp/`: `pnpm pack --pack-destination "$TMPDIR/oe-mcp"` (`prepack` builds `dist/stdio.js`) and `npm stage publish "$TMPDIR/oe-mcp/openentity-mcp-0.3.0.tgz" --access public`. Staging needs no 2FA, and npm creates the package with a `0.0.0-stage` placeholder.
4. Approve every staged version, `@openentity/mcp` 0.3.0 included, at https://www.npmjs.com/settings/willcybertron/staged-packages (one 2FA session).
5. Later, on the day of the next batch that changes `mcp` and before running `publish.yml` for it, add the trusted publisher at https://www.npmjs.com/package/@openentity/mcp/access (Trusted publishing, GitHub Actions: organization `moltbot-den`, repository `openentity`, workflow `publish.yml`, no environment; leave `npm publish` off so the workflow only stages), then put `mcp` back in the `packages` input. Not sooner: npm expires a new trusted publisher that has not published within 2 days.
