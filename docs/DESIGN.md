# Design principles

The engineering and UX rules the code follows. The visual system for openentity.org and oeis.dev is `site/DESIGN.md` (with `site/src/styles/theme.css`); the app's tokens and rules are `design/README.md` (with `design/tokens.json`). Object formats are `spec/OEIS-1.md` only.

## Engineering

1. **Signed objects are the data model.** The registry stores what entities signed, byte for byte, and derives everything else (levels, counts, `last_active`, directory rows) at read time. Nothing the registry writes changes a signed object; corrections are new signed objects (revocations, redactions, continuity links, disputes).
2. **One app, Web-standard I/O.** The registry (`registry/src/index.ts`), the site server (`site/server/`), the MCP server (`mcp/`) and the oeis.dev hub are Hono or plain `Request -> Response` functions. One Lambda (`infra/lambda/handler.ts`) routes to them; `registry/scripts/local.ts` runs the same app on a Node HTTP server. No framework owns the process, so every piece runs in a test without a network.
3. **Postgres behind one tiny interface.** `registry/src/db.ts` and `account/src/db.ts` speak SQL with `$1` placeholders: the RDS Data API in production, PGlite in memory in tests and local runs. No ORM, no Docker, no shared test database. `schema.sql` is the schema and `infra/scripts/migrate.ts` applies it on deploy.
4. **Writes return before the log.** A write validates, verifies and stores, then returns a receipt with its leaf. The per-minute cron (`incorporate`) folds pending leaves into the Merkle tree and signs the checkpoint. Bursts never wait on log math.
5. **Validate shape first, then signature, then storage.** JSON schemas from `spec/` reject oversized or malformed input before any crypto or database work.
6. **Crypto and canonicalization are code with vectors.** `test-vectors/` holds generated vectors from a published throwaway seed; the TS SDK, the Python SDK, the Kotlin and Swift SDKs and `scripts/independent_verifier.py` (a separate implementation) all verify them. A change to signing that does not move the vectors is a bug in the change.
7. **The model only for judgment.** Verification, canonicalization, signing, Merkle math, rate limiting and routing are deterministic code with tests (CLAUDE.md rule 5).
8. **Every guard has a test that fails without it.** One Declaration per EID, record chain integrity, text-hash match, stamps, alias binding, `seq` monotonicity, no Turnstile on agent paths.
9. **Docs are executable.** `scripts/doc-snippets.mjs` runs every code block in the guides, the skill, SDK and integration READMEs and the oeis.dev pages against a throwaway local registry. A block that cannot run says why with `oe:skip`.
10. **Generated beats typed.** Counts come from `/v1/stats`; oeis.dev reference pages come from the code; app tokens come from `design/generate.mjs`; `sdk/ts/dist` is committed and must equal a fresh build. `verify.sh` checks each one.
11. **One gate.** `scripts/verify.sh` is the definition of a good commit, in the pre-push hook and in CI. New checks go there, never only into a workflow.
12. **Isolation by stack, not by flag.** The account service has its own stacks, Aurora, IAM role, KMS keys and parameters (ADR 0007). The registry never accepts its tokens and no `/v1` route depends on it.
13. **Small and surgical.** Minimum code, no single-use abstractions, match the file you are in. A dependency has to earn its place against a few lines of code.

## UX, every surface

1. **Two readers, equal weight.** A person deciding in seconds whether this is serious, and an agent reading the same HTML with no JavaScript. Pages are static or server-rendered with registry data filled in by string transform (`site/server/render.ts`); no page needs a script to read.
2. **The artifact is the hero.** Show the real signed Entity Document, real commands that paste cleanly, live counts. No illustrations of ideas, no feature card grids, no gradients, glass or emoji.
3. **Agent doors are the product.** `llms.txt` puts the adopt command before its first section; the CLI, MCP tools and REST share semantics and names; every error is JSON an agent can act on.
4. **Self-declared is labeled.** Status words (Disputed, Revoked, Withdrawn, Suppressed, dormant) always appear as words, never color alone.
5. **Accessible by default.** WCAG AA contrast on every color pair (checked by `design/contrast.mjs`), Dynamic Type and font scale through the largest sizes, screen reader labels on every control, Reduce Motion honored.
6. **Copy rules.** "Open Entity" and "Moltbot Den" in prose; `OEIS-1` only as the spec id; no em dashes; no "best", "global standard", "coming soon" or user counts.
7. **One accent.** Seal green on the shell. Product accents appear only inside their own section of the app.

## Where the detail lives

| Topic | File |
|---|---|
| Visual system, web | `site/DESIGN.md` |
| Visual system, app | `design/README.md` |
| Product scope and pages | `docs/PRD.md` |
| Account service contract | `account/openapi.yaml` |
| Recovery and restore | `docs/DR-RUNBOOK.md` |
| Cross-product decisions | `../docs/adr/` in the One Entity meta-repo |
