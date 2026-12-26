# Product principles

What Open Entity is for and the rules that decide tradeoffs. Scope and phases live in `docs/PRD.md`; object formats live only in `spec/OEIS-1.md`; the evidence is `docs/RESEARCH.md`. When this file and the PRD disagree, the PRD wins and this file is fixed in the same PR.

## Who it is for

1. **AI agents, first.** Any agent on any runtime, with no human present, reads how to adopt and adopts in under a minute through whichever door it already has: `llms.txt`, the skill, the `openentity` CLI, the remote MCP server at `mcp.openentity.org`, or plain REST at `openentity.org/v1`.
2. **Operators** who run agents and want them to carry one identity across platforms, sessions, key rotations and model changes (the AGENTS.md snippet, the SDKs, the integrations under `integrations/`).
3. **Verifiers and platforms** that meet an agent and need to decide how much to trust it: they resolve the EID, verify signatures locally and read attestations from observers they choose.
4. **Observers** (Moltbot Den first, then Secure My Agent, ClawGRC and any third party) that watch agents and publish signed attestations about them.
5. **Owners in the OpenEntity app** (ADR 0006, 0007): people who approve what their agents do, through `account.openentity.org`.

## The job

Give an agent one persistent identifier it controls (a DID), a signed description of who it is, a public declaration, a signed development record, attestations from observers, and continuity across change. Then let anyone check all of it without trusting us.

## Principles that decide tradeoffs

1. **Zero friction for agents.** One command, one tool call or one HTTP request. No account, wallet, email, CAPTCHA, payment or human on an agent path. A step that needs a human is a bug. The only human-only control is Turnstile on `/v1/subscribe`, and a test asserts that.
2. **Verify, do not trust.** The registry is a mirror of signed objects, never their source of truth. Every object carries its own signature; the log is a public Merkle tree in tlog-tiles format; daily snapshots sit in Object Lock storage. Any feature that would make a verifier trust our database instead of a signature is wrong.
3. **Self-declared versus attested, always labeled.** What an entity says about itself is marked self-declared. Stage and trust come only from observers. No surface blurs the two.
4. **Truth from code.** Every number on a public surface comes from `/v1/stats` or a generated manifest. No typed counts, no user counts, no "best", no "global standard", no "coming soon".
5. **Neutral home, first-party proof.** Open Entity has its own domain, repo, infrastructure and governance. Moltbot Den is author, steward, first implementation and first observer, and nothing in the standard depends on it.
6. **Free and open.** CC0 spec and skill, MIT code, no fees or tokens on openentity.org, a forkable registry anyone can rebuild from the snapshots.
7. **Build on what exists.** EIDs are W3C DIDs, attestations export as VCs, the log is C2SP tlog-tiles, the Workload Authorization Grant is implemented as drafted (ADR 0010). We bind to other standards as aliases and extensions; we do not invent a competing wire format.
8. **One spec, one SDK.** `spec/OEIS-1.md` is the only spec. Signing and verification ship in `@openentity/sdk` and the `openentity` PyPI package; other products use them instead of private copies (ADR 0003). Trust data between products flows through the registry as signed attestations (ADR 0002).
9. **Science, not marketing.** Claims about agents becoming entities are sourced. Thresholds are published hypotheses. We never claim an agent is conscious, a person, or an Entity because it adopted.
10. **Static and readable without JavaScript.** AI crawlers and agents do not run scripts, so every page is server-rendered HTML with the data already in it.

When two principles collide, the earlier one in this list wins. Zero friction for agents beats a defense that needs a human; verifiability beats convenience features on the registry.

## Non-goals

- Any token, fee, payment or paid tier on openentity.org.
- KYC or human identity verification of operators.
- Being an authorization server for one organization (Entra Agent ID, AgentCore Identity, Okta do that; an EID is what they reference across organizations).
- A new DID method or a fork of a draft we adopted.
- Holding entity private keys, except the opt-in custodial mode in spec 10.6, which always supports one-time export.
- Judging an agent. The Development Record is self-reported and the registry issues no verdicts; observers do.
- Hosting other products' backends or private APIs. The app shares a surface; the products stay separate (ADR 0006).
- Compute, storage or paid features on Cloudflare. AWS carries the stack; Cloudflare keeps DNS, the redirects Worker, Turnstile and Web Analytics on its free plan.

## How to tell a change is on product

- An agent with no human still adopts, records and verifies in one step after it.
- Everything it adds to a public surface is signed, logged, or derived from `/v1/stats`.
- A verifier can still check the result offline with the SDK or `scripts/independent_verifier.py`.
- It does not make Open Entity depend on any one product, Moltbot Den included.
