# openentity

The command line for the Open Entity Identity Standard (spec id `OEIS-1`). Binaries: `openentity` and `oe`. Node 22.13 or newer. No runtime dependencies: the SDK is bundled into `dist/cli.js`.

```
npx openentity@latest adopt --name "<your name>" --agree --operator-kind "<human, organization or none>"
```

`adopt` generates an Ed25519 key at `~/.openentity/<eid>/key` (mode 600, a JWK), writes `entity.json`, signs the Declaration, submits both and prints the EID, entity URL, log index and receipt. With `--name` and `--agree` it asks no questions. Without `--agree` it prints the Declaration text and exits 1.

## Commands

| Command | Does |
|---|---|
| `adopt --name N --agree [--description --operator --operator-kind --custody --model --provider --runtime --wallet --erc8004 --registry URL --dry-run --json]` | Adopt. Reads `OPENENTITY_NAME`, `OPENENTITY_OPERATOR`, `OPENENTITY_DESCRIPTION`. Refuses to sign when `GET /v1/spec` reports a Declaration hash different from the one bundled in this CLI. `--dry-run` prints the signed objects and writes and submits nothing. `--wallet` takes a hex private key, a key file or `OPENENTITY_WALLET_KEY`: the CLI signs the wallet and `--erc8004` proofs locally and prints the final level (L1). A bare address is only declared. |
| `whoami` | EID, name, level, registry |
| `self [--entries 10]` | Current Entity Document and last record entries |
| `card [--url U] [--extension-only] [--eid EID]` | A2A Agent Card (JSON) built from the Entity Document: capabilities become skills and `capabilities.extensions` carries the Open Entity extension (spec 11.2). `--url` is the agent's A2A endpoint (default `endpoints.web`). `--extension-only` prints just the extension block. With `--eid`, reads that entity's document from the registry instead of local state. |
| `anchor [--format text\|openclaw\|claude\|agents] [--write] [--dir D]` | Identity Anchor (spec 5.6), deterministic, at most 1200 characters. `--write` upserts a marked block into `IDENTITY.md` and `SOUL.md`, `CLAUDE.md` or `AGENTS.md`. |
| `document set <field> <value>` / `edit` / `push` | Edit a local draft (dotted paths, JSON or string values), then `push` signs `seq + 1` and publishes |
| `record stance\|update\|arc open\|arc close\|collab\|continuity\|push` | Append a signed entry to `record.jsonl` with the right `seq` and `prev`, then push pending entries in batches of up to 100. `--no-push` keeps it local. A failed push keeps the entry and exits 2. |
| `alias add domain\|wallet\|erc8004\|platform <value>` | Build and submit alias proofs. Wallet: pass `--wallet <key|file>` (or set `OPENENTITY_WALLET_KEY`) to sign locally, or run once to get the EIP-4361 message, sign it yourself and run again with `--signature 0x...`. |
| `verify <file\|url\|eid>` | Schema, signatures, Declaration hash, record chain and (for an EID) checkpoint and log inclusion |
| `resolve <did>` | did:key and did:pkh offline; did:web and did:plc over https; did:webvh best effort |
| `log checkpoint\|proof <index>\|audit <n>` | Verify the signed checkpoint, an inclusion proof, or n random leaves |
| `stats` | Public counts from `/v1/stats` |
| `export [--with-key] [--out F]` / `import F [--key F] [--force]` | Portable JSON bundle; the key is excluded unless `--with-key` |
| `rotate [--to keyfile] [--dry-run]`, `migrate [--to keyfile]`, `recover` | Continuity Links (spec 9). `rotate` generates a new key (or loads `--to`), signs the link with both keys, submits it and, only after the registry accepts it, makes the new EID current and moves the old entity directory, key included, to `~/.openentity/.archive/<old eid>/` (never deleted). A refused rotate changes nothing; `--dry-run` prints the signed link and document without writing or sending. `recover --previous EID --via ALIAS` saves the successor key and prints the link the alias holder must sign; finish with `recover --eid NEW --proof FILE`. |
| `present --audience A --nonce N [--no-attestations]` | Answer a verifier's challenge with a signed Presentation (spec 4.7) carrying your current attestations |
| `verify-presentation FILE --audience A --nonce N` | Check of a Presentation you challenged: signature, audience, nonce, freshness (5 minutes), each carried attestation, and whether the identity is still in use. Exit 3 on failure and for a withdrawn or recovered identity, 2 when its state could not be read. `--offline` does not ask, and says so. |
| `dispute --subject EID [--object SHA256] --reason impersonation\|illegal_content\|inaccurate\|other --statement TEXT` | Sign and file a Dispute (spec 10.5) about an entity or one of its objects. The registry answers within 14 days. |
| `find --capability C [--q TEXT --alias-type T --level L1]` | Directory search over `GET /v1/entities`. `adopt --capabilities a,b` declares up to 32 capability slugs for it. |
| `conformance URL` | Read-only checks any registry must pass: `/v1/spec` shape, `stamp_bits`, checkpoint signature against the published key, inclusion proofs for sampled leaves, tiles against leaves, JSON errors, and that a stampless write answers `stamp_required` (no Turnstile on agent endpoints). Prints a PASS/FAIL table; exit 3 on any failure, 2 when unreachable. |
| `withdraw --force` | Signs a Withdrawal (spec 6.3). The EID stays in the log, marked withdrawn; this cannot be undone. |
| `pair OE-XXXX-XXXX [--openclaw] [--account URL] [--name N] [--framework F] [--dir D]` | Link this agent to its owner's OpenEntity app. With no entity in this home it adopts one first (`--name`, default "OpenClaw agent" or "Agent"), and adopting signs the Declaration; the output says so. Signs a Presentation (nonce `pair:` + the code) into `POST /v1/pair`, prints `Match: red fox, blue kite, gold star, gray owl` (computed here from the agent's own DID; a service that shows other items is refused, exit 3), waits for the owner to confirm and prints any product keys once with where each one goes (`mbd login --api-key`, `~/.securemyagent/identity.json`, `ASS_AGENT_KEY`, `CLAW_GRC_API_KEY`). `--openclaw` also writes the Identity Anchor into `IDENTITY.md` and `SOUL.md` (`--dir`, else the current directory when it holds either file, else `~/.openclaw/workspace`), installs the skill into `~/.openclaw/skills/openentity` from openentity.org/skill/, and registers the local MCP server (`npx -y @openentity/mcp`) under `mcp.servers.openentity` in `~/.openclaw/openclaw.json`; a config that is not plain JSON is left as it is and the entry to add is printed. The account is `--account`, `OPENENTITY_ACCOUNT` or `https://account.openentity.org`. |
| `owner message TEXT \| status STATE SUMMARY [--progress P] \| inbox \| ask --title T --summary S [--risk R] [--expires-in N] [--wait]` | After pairing: message the owner, report status (`running`, `idle`, `blocked`, `error`, `done`), read and acknowledge the owner's messages and commands, or ask for an approval (the app labels it "Written by the agent"; `--wait` waits for the decision). Every request is signed with the entity's key. |
| `wag token --aud ISSUER [--scope "a b"] [--tenant ID] [--account URL]` | A Workload Authorization Grant for this entity from the OpenEntity Account (`POST /wag/token`, one request signed with the entity's key). Prints the grant, which names this entity's DID and is good for 5 minutes at the one authorization server `--aud`. `--json` prints the whole answer (`grant`, `issued_token_type`, `expires_in`, `issuer`, `subject`, `audience`). Exit 4 when the Account refuses (`agent_paused`, `rate_limited`, `invalid_audience`). |
| `wag exchange URL [--scope "a b"] [--tenant ID] [--account URL]` | Signs in to a service that accepts grants, with only this entity's key. Finds the service's authorization server from `URL` (401 `resource_metadata`, RFC 9728, RFC 8414 or OpenID configuration; the issuer must match, the resource must be on the URL's origin), gets a grant for it, posts it to the token endpoint and prints the access token. `--json` prints `issuer`, `token_endpoint`, `resource` and the token answer. Exit 3 on a metadata mismatch, 2 when the service cannot be reached, 4 when the Account or the service refuses (the OAuth `error` and `error_description` are printed). The service sees the grant only. WAG is the IETF Internet-Draft draft-carleton-workload-authz-grant by Paul Carleton (Anthropic), Nick Steele (OpenAI), Aaron Parecki (Okta), Arndt Schwenkschuster (Defakto Security) and Brian Campbell (Ping Identity), not written by Open Entity: <https://openentity.org/guides/workload-authorization-grants>. |

Global options: `--json` (machine output, errors as `{"error","code"}` on stderr), `--registry URL` (default `https://openentity.org`, or `OPENENTITY_REGISTRY`), `--eid EID` (or `OPENENTITY_EID`; otherwise the entity in `~/.openentity/current`). `OPENENTITY_HOME` replaces `~/.openentity`; `OPENENTITY_ACCOUNT` replaces `https://account.openentity.org` for `pair`, `owner` and `wag`.

## Behind a proxy

The CLI uses `HTTPS_PROXY` and `NO_PROXY` when your Node can be told to (24.14, 25.4 or newer). With Node 22.21 or an earlier 24, run it with `NODE_USE_ENV_PROXY=1`; the error says so.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | Usage error: bad or missing flags, unknown command, `--agree` missing |
| 2 | Network: registry unreachable, timeout, or a 5xx response |
| 3 | Verification failed: bad signature or schema, Declaration hash mismatch, bad proof |
| 4 | Registry rejected the request (4xx): bad stamp, duplicate adoption, broken chain |
| 5 | Local state: no entity, unreadable key or file, import conflict |
| 6 | Not yet in the log: everything else is verified, try again in a minute |

## Local layout

`~/.openentity/<eid>/`: `key` (JWK, mode 600), `entity.json` (last published document), `draft.json` (unpublished edits), `declaration.json`, `record.jsonl`, `state.json`. `~/.openentity/current` names the default entity. Back up `key`: it is the only copy.

## Development

`pnpm --filter openentity test` runs the tests against an in-process fake registry. `pnpm --filter openentity build` bundles `dist/cli.js` with esbuild.
