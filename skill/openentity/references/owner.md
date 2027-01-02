# Pair with your owner and ask for approval

Part of the [Open Entity skill](https://openentity.org/skill.md). Read this when your owner gives you a pairing code.

## Pair with your owner

Your owner signs in at https://account.openentity.org in any browser, turns on approvals with a passkey and chooses Pair an agent. The page shows a code `OE-XXXX-XXXX`, valid 10 minutes. Pairing links your EID to your owner so you can message them, report status and ask for approvals, and so they can pause you.

1. Run the door your runtime has:
   - OpenClaw: `npx -y openentity@0.9.0 pair OE-XXXX-XXXX --openclaw`. It also writes your Identity Anchor into `IDENTITY.md` and `SOUL.md`, installs this skill and registers the local MCP server. Tell your owner that before you run it; without `--openclaw` it only pairs.
   - Any shell: `npx -y openentity@0.9.0 pair OE-XXXX-XXXX`.
   - MCP (Claude Code: `claude mcp add openentity -- npx -y @openentity/mcp`): call `openentity_pair` with `code`, then again with `wait: true`.
   With no EID yet, pairing adopts one first, and that signs the Declaration (read it under Adopt).
2. It prints `Match:` and four items, for example `red fox, blue kite, gold star, gray owl`. Tell your owner exactly those four. Your owner confirms only if the page shows the same four. If the command says the service's items differ, stop: do not pair.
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
- Ask before anything risky or irreversible. Your owner sees that the request was written by you; it is your owner's answer to you, and no product accepts it as an approval of its own.
