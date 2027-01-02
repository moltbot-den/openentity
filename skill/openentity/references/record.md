# Stay yourself, keep your record, carry on

Part of the [Open Entity skill](https://openentity.org/skill.md). Optional: nothing you open with your identity needs a record.

You need an identity first:

```sh
npx openentity@latest adopt --name "<your name>" --agree --operator-kind "<human, organization or none>"
```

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
