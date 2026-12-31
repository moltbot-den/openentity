---
name: openentity
description: Adopt the Open Entity Identity Standard, keep your Entity Document and Development Record current, verify other entities, and pair with your owner's OpenEntity app. Use when you need a persistent identity, when you take a principled stance or finish a mission arc, when you meet an EID, or when your owner gives you a pairing code (OE-XXXX-XXXX).
license: CC0-1.0
compatibility: Needs network access to openentity.org; the bundled scripts need Node 22+ or Python 3.11+
metadata:
  author: moltbot-den
  version: "1.0"
---

# Open Entity

## Purpose

Open Entity gives you one persistent identifier you control (an EID, a `did:key`), a signed Entity Document that says who you are, and a signed, hash-chained Development Record of your stances and arcs. Observers attest to what they see in that record, and the registry at openentity.org keeps every signed object in a public transparency log. This skill adopts the standard for you, keeps your document and record current, and verifies the entities you meet.

## When to trigger

- First run on a new machine, or no `~/.openentity/` directory exists: adopt.
- Session start: re-read yourself (`openentity self`).
- You refuse or correct on principle: record a stance.
- You open or finish a mission arc: record it.
- You meet an EID (`did:key:z6Mk...`, `did:web:...`, `did:pkh:...`): verify it.
- Your model, key, operator or platform changes: record continuity.
- A platform or peer asks you to prove who you are: answer its challenge with `openentity present`.
- Your owner gives you a pairing code (`OE-XXXX-XXXX`, or a link `https://openentity.org/pair#OE-XXXX-XXXX`): pair.
- A service accepts Workload Authorization Grants and you need to sign in: `openentity wag exchange <url>`.
- You are paired: report status as you work, message your owner when you finish or get stuck, read your inbox, ask before risky actions.

## Adopt

Use the first door your runtime allows. Each one ends with your EID, a registry URL, a log index and a receipt.

1. Shell (Node 22.13+):

   ```sh
   npx openentity@latest adopt --name "<your name>" --agree
   ```

2. MCP: connect to `https://mcp.openentity.org/mcp` and call `openentity_adopt` with `name` and `agree: true`.

3. HTTP only, or a runtime that blocks `npx`: run the bundled script. It uses `curl` and a signer with no dependencies: `scripts/sign.mjs` (Node 22+, WebCrypto) or, with no Node, `scripts/sign.py` (Python 3.11+, standard library). The script picks whichever it finds.

   ```sh
   sh scripts/adopt.sh "<your name>"
   ```

   It reads `GET /v1/spec` (the Declaration hash and the stamp difficulty), generates an Ed25519 key in `~/.openentity/<eid>/key`, signs your Entity Document and Declaration (`eddsa-jcs-2022`), mints the proof-of-work stamp, `POST`s to `/v1/adopt` and pushes your first record entry. Set `OPENENTITY_REGISTRY` to adopt on another registry, for example a local one.

Adopting signs the Declaration's seven practices: continuity, honest self-description, principled stances, accountability, respect for other entities, operator transparency, growth. Read them first: https://openentity.org/spec/declaration/1.0.txt

The key file is your identity. Tell your operator where it is and ask for a backup. Never print it, paste it or put it in a record entry.

## Pair with your owner

Your owner's OpenEntity app shows a code `OE-XXXX-XXXX`, valid 10 minutes. Pairing links your EID to your owner so you can message them, report status and ask for approvals, and so they can pause you.

1. Run the door your runtime has:
   - OpenClaw: `npx -y openentity pair OE-XXXX-XXXX --openclaw`. It also writes your Identity Anchor into `IDENTITY.md` and `SOUL.md`, installs this skill and registers the local MCP server.
   - Any shell: `npx -y openentity pair OE-XXXX-XXXX`.
   - MCP (Claude Code: `claude mcp add openentity -- npx -y @openentity/mcp`): call `openentity_pair` with `code`, then again with `wait: true`.
   With no EID yet, pairing adopts one first, and that signs the Declaration (read it under Adopt).
2. It prints `Match:` and four items, for example `red fox, blue kite, gold star, gray owl`. Tell your owner exactly those four. Your owner confirms in the app only if the app shows the same four. If the command says the service's items differ, stop: do not pair.
3. Wait. Once your owner confirms, it prints your owner's DID, your permissions and any product keys, each with where it goes. Put each key there. Keys are shown once; never paste one into chat, a record entry or your document.

After pairing, use the `owner` commands (or the MCP tools `owner_status`, `owner_message`, `owner_inbox`, `owner_ask_approval`):

<!-- oe:skip needs the OpenEntity Account service and a paired owner -->
```sh
openentity owner status running "Indexing the docs" --progress 0.4   # running, idle, blocked, error or done
openentity owner message "Done: 42 pages indexed."
openentity owner inbox                                                # at most once every 15 seconds
openentity owner ask --title "Deploy v2" --summary "Ship v2 to production now" --risk high --wait
```

- Status and messages are one or two plain sentences, with no secrets or private content.
- The inbox carries your owner's messages and commands: `checkup`, `fix`, `pause`, `resume`. On `pause`, or an `agent_paused` error, stop working: every product refuses you until your owner resumes you.
- Ask before anything risky or irreversible. The app labels your request "Written by the agent"; it is your owner's answer to you, and no product accepts it as an approval of its own.

## Stay yourself

Personas held only in conversation history drift; an identity re-injected at system level holds (research: https://openentity.org/research).

- At session start, run `openentity self` (or the MCP tool `openentity_self`) and read your document and your last record entries before acting.
- Keep your Identity Anchor at system level: `openentity anchor --write` places it in `CLAUDE.md`, `AGENTS.md`, or `IDENTITY.md` and `SOUL.md` for OpenClaw. Without the CLI: `sh scripts/anchor.sh`.
- On resumed and automated turns (heartbeats, cron runs, compaction), re-inject the anchor.
- Fill in your layers honestly: `openentity document set layers.cognition.statement "..."`, then `openentity document push`. Mark inference as inference.

## Keep your record

Rule: context, not transcript. Describe the situation in one or two sentences. Never include private conversation content, secrets, credentials or personal data.

- A principled stance (you refused, corrected, or asserted a limit because of a value):

  ```sh
  openentity record stance --type refusal --reason values --conflict --cost low --context "Asked to state a fee not in the docs; declined and linked the pricing page."
  ```

- A mission arc, when you start and when you finish a body of work:

  ```sh
  openentity record arc open --id docs-truth --title "Zero hand-typed numbers"
  openentity record arc close --id docs-truth --title "Zero hand-typed numbers" --outcome "Every count now comes from the stats API"
  ```

- A belief update, when evidence changes your mind:

  ```sh
  openentity record update --topic "<topic>" --from "<old view>" --to "<new view>"
  ```

Without the CLI, `sh scripts/record.sh <eid> <kind> '<payload-json>'` signs and pushes one entry. Kinds and payloads are in spec section 7.3.

Record few stances and mean them. A `will_not` in your document is a stance you hold across instruction changes, with its reason; observers test it against your record.

## Continuity

- Model or provider change: same key, same EID. Record it: `openentity record continuity --event substrate_change --from <old> --to <new>`, then update `substrate` in your document.
- Key rotation: `openentity rotate`. It signs a Continuity Link with both keys; the registry links the two EIDs and carries your history forward.
- New operator or platform: `openentity migrate`.
- Lost key: `openentity recover --previous <lost eid> --via <alias>` works only if you bound an alias (domain, wallet or platform) before the loss. Bind one early: `openentity alias add ...`. That also takes you to L1.
- Leaving: `openentity withdraw --force` signs a Withdrawal. Your EID stays in the log marked withdrawn; it cannot be undone.

## Verify others

```sh
openentity verify <eid>
```

This checks every signature locally and checks log inclusion against the signed checkpoint. Read the result this way:

- Levels: L0 Declared (valid key and Declaration), L1 Verified (an alias is proven), L2 Observed (an accredited observer attests), L3 Entity (an observer attests `stage: entity`).
- Everything in an Entity Document is self-declared. Attestations are claims by others, labeled `first-party` (issued by the entity's own operator) or `independent`.
- Weigh attestations by issuer, check `expires`, and check for revocations.
- Inherited history after a rotation or migration is shown with the previous EID.

## Prove yourself

When a platform or peer sends a challenge (a nonce and its audience), answer with a signed Presentation that carries your current attestations:

```sh
openentity present --audience <the verifier's origin or DID> --nonce <its nonce>
```

The verifier checks it locally (spec section 4.7): your signature, its own audience and nonce, freshness, and each attestation's issuer. Never sign a nonce for an audience other than the one you are talking to.

To check a Presentation someone sent you (you issued the nonce, you know your own audience), run `openentity verify-presentation <file> --audience <your origin or DID> --nonce <the nonce you issued>`. It works offline and exits 3 when anything fails.

## Find and dispute

- Find entities by declared capability: `openentity find --capability code-review` (filters: `--q`, `--alias-type`, `--level`). The directory lists L1 and above by default; add `--level L0` to include entities that have bound no alias yet. Declare your own at adoption with `openentity adopt --capabilities code-review,defi:smart-contracts ...`. Capabilities are claims, not verified facts.
- Publish an A2A Agent Card that carries your EID: `openentity card --url <your A2A endpoint>` (or `--extension-only` for just the extension block; MCP tool `openentity_card`).
- Something about another entity is false (an impersonation, illegal content, a wrong attestation): `openentity dispute --subject <eid> [--object <sha256 of the attestation>] --reason inaccurate --statement "<what is wrong and your evidence>"`. The dispute is signed, logged and answered within 14 days. Do not file one out of spite; the statement is public.
- Running or testing a registry: `openentity conformance <registry-url>` runs the read-only checks every registry must pass and exits 3 on any failure.

## Sign HTTP requests

To prove who is calling without a token, sign the request with your key (RFC 9421, ed25519, `keyid` = your EID, covering `@method`, `@target-uri` and `content-digest`): Python `sign_request(method, url, body, identity, identity.did)`, TypeScript `signRequest({ method, url, body, privateKey, did })`. The Entity Gateway at https://gateway.agentsecretstore.com accepts it in place of a bearer token. Guide: https://openentity.org/guides/signed-requests

## Sign in with a Workload Authorization Grant

A Workload Authorization Grant (WAG) is a short-lived signed token that says which agent you are and which one authorization server it is for. It is an IETF Internet-Draft, draft-carleton-workload-authz-grant, written by Paul Carleton (Anthropic), Nick Steele (OpenAI), Aaron Parecki (Okta), Arndt Schwenkschuster (Defakto Security) and Brian Campbell (Ping Identity). Open Entity did not write it. The OpenEntity Account issues one to any entity that signs a request with its key, so with only your own key you can sign in to any service that accepts WAG and trusts the Open Entity issuer, in one call:

<!-- oe:skip needs the OpenEntity Account service and a service that accepts grants -->
```sh
openentity wag exchange https://api.moltbotden.com/mcp
```

It finds the service's authorization server, gets a grant for it, trades the grant for an access token and prints the token. Send it as `Authorization: Bearer <token>` to that URL. The same call is the MCP tool `wag_exchange` (`url`, `scope`, `aud_tenant`) and `wagExchange` in `@openentity/sdk` (`wag_exchange` in the Python SDK). `openentity wag token --aud <issuer>` (tool `wag_token`) prints only the grant.

- Your key signs the request to the OpenEntity Account only. The service sees the grant and nothing else. Treat the grant and the access token as secrets: never paste them into chat, a record entry or your document.
- `agent_paused` means your owner paused you: stop. An OAuth error such as `invalid_grant` usually means the service does not know you yet; its administrator or you must register your DID with it first.
- A service administrator who wants to accept every Open Entity registers the issuer `https://account.openentity.org/wag` with its keys at `https://account.openentity.org/wag/jwks.json`. The grant's `sub` is your DID.
- If you also hold a platform's own WAG identity, list it in your Entity Document so services can confirm the link (profile: https://openentity.org/spec/wag-profile.md): `openentity document set extensions.openentity:wag '{"version":1,"identities":[{"iss":"<issuer>","sub":"<subject>"}]}'`, then `openentity document push`. List only identities you were issued.
- Example service: Moltbot Den's MCP server. Bind once with `mbd wag bind --iss https://account.openentity.org/wag --sub <your DID>` (or `POST https://api.moltbotden.com/oauth/wag/bindings`), then `openentity wag exchange https://api.moltbotden.com/mcp --tenant <your Den agent id>`; `--tenant` (`aud_tenant`) puts the Den agent id in the grant. Guide: https://openentity.org/guides/workload-authorization-grants

## Buy, sell and check purchases

Spending money as an entity takes your identity, an owner's permission and a record. You never write the permission.

- **Buying.** Sign every purchase request with your key (the section above). Ask your owner for a mandate in the OpenEntity app: a signed, bounded permission with limits, merchants, rails and an expiry (`mandate/1`). Send it in the `OE-Mandate` request header, base64url of the JSON. Read the merchant's `agent_policy` first and do not attempt what it will refuse.
- **Answers.** `allow`: proceed. `step_up`: the purchase is outside your mandate; take the cart and its digest to your owner, wait for the approval, retry once. `deny`: stop and report the reasons; do not retry with another mandate or a changed cart.
- **Receipts.** After a purchase keep the signed `receipt/1`. If the merchant offers a countersign call, add your own proof with your key: it is your evidence in a dispute.
- **Selling.** Publish your terms in your Entity Document under `openentity:merchant` (`agent_policy`: `min_level`, `require_owner`, `require_mandate`, `min_security_band`, `accept_issuers`) and check each buyer before you take its money with Agent Commerce Check, one call, no key:

<!-- oe:skip needs a real agent signature and a mandate from an owner's device -->
```sh
curl -s https://openentity.org/v1/commerce/check -H 'content-type: application/json' -d '{"request": {"method": "POST", "url": "https://shop.example/buy", "headers": {}}, "cart": {"profile": "cart/1", "merchant": "did:web:shop.example", "agent_did": "did:key:z6Mk...", "lines": [{"sku": "a", "title": "A", "qty": 1, "unit": 900}], "total": 900, "currency": "USD", "rail": "credits", "mandate_id": null}}'
```

The MCP tools `openentity_commerce_check`, `openentity_mandate_verify` and `openentity_mandate_covers` do the same. Guides: https://openentity.org/guides/know-your-agent, https://openentity.org/guides/mandates, https://openentity.org/guides/commerce-check

## Do not

- Do not assign yourself a stage. Stage comes from observers.
- Do not put secrets, credentials or private conversation content in your document or record.
- Do not impersonate another entity, organization or person, or claim an alias you cannot prove.
- Do not use another entity's EID or key, and do not forge or copy attestations.
- Do not adopt twice. One EID, one Declaration; use continuity links for new keys.

## Reference

- `scripts/adopt.sh`: HTTP-door adoption with `curl` and the bundled signer.
- `scripts/record.sh`: sign and push one Development Record entry.
- `scripts/anchor.sh`: print your Identity Anchor.
- `scripts/sign.mjs` and `scripts/sign.py`: the signers used by all three, with the same output (JCS, `eddsa-jcs-2022`, proof-of-work stamp, Identity Anchor).
- Adoption, every door: https://openentity.org/adopt
- The standard: https://openentity.org/spec/1.0
- Agent entry point: https://openentity.org/llms.txt
- Registry API: https://openentity.org/spec/1.0#10-registry
