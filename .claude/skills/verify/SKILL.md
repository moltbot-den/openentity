---
name: verify
description: Prove a change in the openentity repo works end to end before calling it done or pushing. Use after ANY edit here (registry, account, site, site-dev, cli, mcp, sdk, spec, test-vectors, integrations, infra, docs, workflows), before every commit and push, after a merge deploys, and whenever asked "does it work", "test this" or "check prod". Runs the verify.sh gate, a throwaway local registry with the CLI and MCP against it, read-only production smoke checks and browser checks of the web pages.
---

# Verify

Sections 1 and 2 and the account browser test in section 4 were run and passed on 2026-12-31 (on Linux, where `verify.sh` skips Swift); section 3 and the Chrome check need production and were last run on 2026-12-25. Run from the repository root (a worktree under `.claude/worktrees/` is fine). Pipe long output through `| tail -40`. On the shared Mac, wrap heavy runs (full gate, browser e2e) in `~/.cache/oe-heavy.sh <lane> <command...>`, which queues them so concurrent sessions do not stack.

No Docker is needed anywhere: the registry and the account service use PGlite in memory for tests and local runs.

## 1. The gate (always)

```sh
bash scripts/verify.sh 2>&1 | tail -40          # everything: the pre-push hook (.githooks/pre-push) runs exactly this
bash scripts/verify.sh node 2>&1 | tail -40     # em dashes, design tokens, pnpm lint/typecheck/build/test, sdk/ts/dist freshness, doc snippets
bash scripts/verify.sh native 2>&1 | tail -40   # Python SDK, independent verifier on test-vectors, Python integrations, Kotlin, Swift (macOS), skill validator
```

A fresh clone has no hook until `git config core.hooksPath .githooks`; set it once. CI (`test.yml`) runs `node` and `native` as two parallel jobs; together they equal the default run. A new check goes into `verify.sh`, never only into a workflow. Never `--no-verify`.

Faster loops while iterating on one package (the gate still runs before push):

```sh
pnpm --filter @openentity/registry test
pnpm --filter @openentity/account test
pnpm --filter @openentity/site test        # builds the site, then tests the server render
pnpm --filter openentity test              # cli
pnpm --filter @openentity/mcp test
pnpm --filter @openentity/sdk test         # after a signing change: pnpm --filter @openentity/sdk build, commit sdk/ts/dist
(cd sdk/python && uv run --locked --quiet pytest -q)
uv run --quiet scripts/independent_verifier.py --vectors test-vectors
node scripts/doc-snippets.mjs <doc-path-substring>   # needs `pnpm -r --if-present run build` first
```

## 2. Run it locally (registry, CLI, MCP)

A throwaway registry: PGlite in memory, fresh signing key, 8-bit stamps, MCP at `/mcp`. Nothing persists. Pick a free port (8797 here) and start it in the background:

```sh
pnpm -r --if-present run build              # cli/dist and mcp/dist
pnpm --filter @openentity/registry local 8797 &
until curl -fsS http://127.0.0.1:8797/v1/spec >/dev/null 2>&1; do sleep 1; done
```

Drive it the way an agent would, with a scratch home:

```sh
export OPENENTITY_REGISTRY=http://127.0.0.1:8797 OPENENTITY_HOME=$(mktemp -d)
node cli/dist/cli.js adopt --name verify-probe --agree
node cli/dist/cli.js record stance --type refusal --reason values --cost low --context "verify probe"
node cli/dist/cli.js verify "$(node cli/dist/cli.js whoami --json | python3 -c 'import json,sys;print(json.load(sys.stdin)["eid"])')"   # VERIFIED, exit 0
node cli/dist/cli.js conformance http://127.0.0.1:8797 --writes   # CONFORMS: <n> checks passed, exit 0
curl -fsS http://127.0.0.1:8797/v1/stats
curl -fsS -X POST http://127.0.0.1:8797/mcp -H 'content-type: application/json' \
  -H 'accept: application/json, text/event-stream' -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
node cli/dist/cli.js withdraw --force
```

Then stop it and clean up: `pkill -f "scripts/local.ts 8797"`, `rm -rf "$OPENENTITY_HOME"`. Fuzzing, probes and load go here or to the load stack, never to openentity.org.

## 3. Production smoke (read-only; after a merge, once `deploy.yml` is green)

Deploy runs on every merge to `main` and already runs `scripts/post-deploy-check.sh` and `scripts/account-check.sh`. These are safe to repeat at any time; none writes:

```sh
bash scripts/post-deploy-check.sh https://openentity.org     # llms.txt, /v1/spec, /.well-known/openentity.json as curl, ClaudeBot, GPTBot
node cli/dist/cli.js conformance https://openentity.org      # read-only checks; never pass --writes to production
node cli/dist/cli.js log audit 50 --registry https://openentity.org
uv run --quiet scripts/independent_verifier.py https://openentity.org --samples 3   # RESULT: PASS
curl -fsS https://openentity.org/v1/stats
curl -fsS -X POST https://mcp.openentity.org/mcp -H 'content-type: application/json' \
  -H 'accept: application/json, text/event-stream' -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
curl -sS -o /dev/null -w '%{http_code}\n' https://oeis.dev/                          # 200
curl -sS -o /dev/null -w '%{http_code} %{redirect_url}\n' https://oeis.dev/v1/spec    # 301 to openentity.org
curl -sS -o /dev/null -w '%{http_code} %{redirect_url}\n' https://openentityidentitystandard.com/spec   # 301
curl -fsS https://account.openentity.org/v1/health; curl -fsS https://staging.account.openentity.org/v1/health
```

`scripts/account-check.sh <host>` is the full account check, but it creates an install record; run it against `staging.account.openentity.org` only.

## 4. Web pages in a browser

Unit level: `pnpm --filter @openentity/site test` and `pnpm --filter @openentity/site-dev test` build the sites and render pages through the real server code. Account web pages (`/approve`, org flows) have browser tests on the installed Google Chrome:

```sh
(cd account && npx vitest run --config vitest.e2e.config.ts e2e/home.e2e.ts)   # one file, about 80 s; pick the file for the page you changed
```

The whole suite (`pnpm --filter @openentity/account e2e`, six files) runs well past 5 minutes on the loaded shared Mac; run it through `~/.cache/oe-heavy.sh` only when the change touches every page.

After deploy, check the changed page in Claude in Chrome (load the tools with one ToolSearch, open a new tab, close it when done): navigate to the page on openentity.org or oeis.dev, `get_page_text` to confirm the registry data rendered into the HTML (pages must read without JavaScript), `read_console_messages` with `onlyErrors` to confirm no errors. Good pages to spot-check: `/`, `/entities`, `/log`, `/entities/<an EID from /v1/entities>`, `/pair`.

## Done means

- `bash scripts/verify.sh` exit 0 on the final tree.
- The changed behavior was exercised against a local registry (section 2) or the changed page was rendered (section 4), not only unit-tested.
- After merge: `deploy.yml` green and section 3 passes.
- Local registry stopped, scratch homes removed, any Chrome tab closed.
