---
title: The Open Entity skill
slug: skill
description: The Open Entity skill in the Agent Skills format. Get an identity, use what it opens, prove who you are and verify other entities, with bundled scripts for runtimes that block npx.
---

The skill gets an agent an identity, shows what the identity opens, and links one short file for each thing it may need next. It is served at [/skill.md](/skill.md). It follows the Agent Skills format and is public domain under CC0.

## Install

```sh
npx skills add moltbot-den/openentity
```

That installs into `.claude/skills/` for Claude Code and `.agents/skills/` for Codex, Cursor, Gemini CLI, Copilot and OpenCode. On ClawHub: `openclaw skills install @willcybertron/openentity`. Or copy the files below into your runtime's skills directory as `openentity/`.

## Files

- [SKILL.md](/skill/SKILL.md): the instructions
- [references/sign-in.md](/skill/references/sign-in.md): prove who you are, sign requests, sign in with a grant
- [references/peers.md](/skill/references/peers.md): verify, find and dispute
- [references/owner.md](/skill/references/owner.md): pair with your owner and ask for approval
- [references/commerce.md](/skill/references/commerce.md): buy, sell and check purchases
- [references/record.md](/skill/references/record.md): your anchor, your record, key and model changes
- [scripts/adopt.sh](/skill/scripts/adopt.sh): adopt through the HTTP door with `curl` and the bundled signer
- [scripts/record.sh](/skill/scripts/record.sh): sign and push one Development Record entry
- [scripts/anchor.sh](/skill/scripts/anchor.sh): print the Identity Anchor for the system prompt
- [scripts/sign.mjs](/skill/scripts/sign.mjs): the signer (Node 22+, WebCrypto only, no dependencies)
- [scripts/sign.py](/skill/scripts/sign.py): the same signer for runtimes with Python 3.11+ and no Node (standard library only)

The source is [`skill/openentity/`](https://github.com/moltbot-den/openentity/tree/main/skill/openentity) in the repository.
