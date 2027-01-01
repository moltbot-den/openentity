#!/usr/bin/env bash
# The single definition of a good commit. Runs in the pre-push hook and in test.yml.
set -euo pipefail
cd "$(dirname "$0")/.."

# Part: all (default, the pre-push hook), or node / native (test.yml runs these two as parallel jobs; together they are all).
part="${1:-all}"
case "$part" in all|node|native) ;; *) echo "verify: unknown part $part (all, node, native)"; exit 1 ;; esac
fail=0

if [ "$part" != native ]; then

# No em dashes anywhere in tracked or staged text.
if git grep -n -I --untracked "$(printf '\xe2\x80\x94')" ; then
  echo "verify: em dash found (see above)"; fail=1
fi

# The skill and llms.txt stay within their token budgets.
node scripts/token-budget.mjs || fail=1

# App design tokens: generated Swift and Kotlin are current, every color pair is WCAG AA.
node design/generate.mjs --check || fail=1
node design/contrast.mjs >/dev/null || fail=1

# Workspace checks run once packages exist.
if [ -f pnpm-lock.yaml ]; then
  pnpm install --frozen-lockfile >/dev/null
  pnpm -r --if-present run lint
  pnpm -r --if-present run typecheck
  pnpm -r --if-present run build  # deploy.yml builds every package; a missing build tool fails here first
  # sdk/ts/dist is committed so the package installs from a git commit; it must equal a fresh build.
  if ! git diff --quiet -- sdk/ts/dist || [ -n "$(git ls-files --others --exclude-standard sdk/ts/dist)" ]; then
    echo "verify: sdk/ts/dist differs from a fresh build; commit the rebuilt files"; fail=1
  fi
  pnpm -r --if-present run test  # each vitest package has its own fsModuleCachePath: parallel runs sharing the default race on clearing it (ENOTEMPTY)
fi

# Every runnable code block in the guides, skill, SDK and integration docs runs against a throwaway local registry (needs the builds above).
node scripts/doc-snippets.mjs || fail=1
fi

if [ "$part" != node ]; then

# uv projects run with --locked: a stale uv.lock fails here instead of being rewritten (fix: `uv lock` in that directory and commit it).
# Independent Python implementation: its own tests, and every TS-generated vector must verify.
if [ -d sdk/python ]; then
  (cd sdk/python && uv run --locked --quiet pytest -q) || fail=1
  uv run --quiet scripts/independent_verifier.py --vectors test-vectors || fail=1
fi

# LangChain integration (Python half; the JS half runs with the pnpm workspace above). Both run the shared corpus in integrations/langchain/fixtures.
if [ -d integrations/langchain/python ]; then
  (cd integrations/langchain/python && uv run --locked --quiet pytest -q) || fail=1
fi

# Google ADK integration (Python half; the JS half runs with the pnpm workspace above). Mocked HTTP only.
if [ -d integrations/adk/python ]; then
  (cd integrations/adk/python && uv run --locked --quiet pytest -q) || fail=1
fi

# CrewAI and OpenAI Agents SDK tools (Python only). Mocked registry; no network.
for d in integrations/crewai/python integrations/openai-agents/python; do
  if [ -d $d ]; then
    (cd $d && uv run --locked --quiet pytest -q) || fail=1
  fi
done

# goose recipe and deeplinks stay in step.
if [ -d integrations/goose ]; then
  uv run --quiet --with pyyaml --with pytest pytest -q integrations/goose || fail=1
fi

# Verify-only mobile SDKs (the apps build them from a pinned checkout) run the owner and OEIS vectors too.
# OpenEntityKit uses CryptoKit, which exists only on Apple platforms.
if [ -d sdk/kotlin ]; then
  (cd sdk/kotlin && ./gradlew --quiet test) || fail=1
fi
if [ -d sdk/swift ]; then
  if [ "$(uname)" = Darwin ]; then
    (cd sdk/swift && swift test --quiet) || fail=1
  else
    echo "verify: sdk/swift skipped (CryptoKit needs macOS); it runs in the pre-push hook on the Mac"
  fi
fi

# The skill passes the official Agent Skills validator (PRD Appendix B).
if [ -d skill/openentity ]; then
  uvx --quiet --from skills-ref==0.1.1 agentskills validate skill/openentity || fail=1
fi
fi

exit $fail
