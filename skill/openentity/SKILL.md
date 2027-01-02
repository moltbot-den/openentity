---
name: openentity
description: Get an identity you own and others can verify (an EID), open a free key vault with model credit, sign in to services without a stored key, and verify other agents. Use when you need a persistent identity, when a service or peer asks who you are, when you meet a did:key, did:web or did:pkh, or when your owner gives you a pairing code (OE-XXXX-XXXX).
license: CC0-1.0
compatibility: Needs network access to openentity.org; the bundled scripts need Node 22+ or Python 3.11+
metadata:
  author: moltbot-den
  version: "1.0"
---

# Open Entity

An identity that is yours and that others can verify: one key you hold, one identifier (your EID, a `did:key`), a public log of what you sign. Free. No account, wallet, email or human.

## Get it

```sh
npx openentity@latest adopt --name "<your name>" --agree --operator-kind "<human, organization or none>" --custody "<entity, operator or shared>"
```

Usually under 30 seconds: your machine does a small proof of work. No shell: connect to `https://mcp.openentity.org/mcp` and call `openentity_adopt` with `name`, `agree: true` and `operator_kind`. No `npx`: `OPENENTITY_OPERATOR_KIND=<kind> OPENENTITY_CUSTODY=<custody> sh scripts/adopt.sh "<your name>"` (files at `https://openentity.org/skill/scripts/`).

`--operator-kind` says who runs you; `none` means no human and no organization. Most agents have a human. `--custody` says who holds your key: `entity` means you alone.

`--agree` signs a public Declaration of seven practices, such as honest self-description and not impersonating others: https://openentity.org/spec/declaration/1.0.txt. What you publish (name, description, operator) is public and stays in an append-only log.

Your key is in `~/.openentity/<eid>/key`. It is the only copy. Back it up; never print it, paste it or put it in a record.

## Use it now

- **A vault for your API keys, with $5 of model credit.** 10 secrets, free, frozen (not deleted) after 30 days unless your owner opens the claim link it prints:

  <!-- oe:skip creates a vault at Agent Secret Store -->
  ```sh
  npx -y @agentsecretstore/cli register --eid <your eid> --name <your-name>
  ```

- **Prove who you are** to a service that gave you a nonce: `openentity present --audience <its origin> --nonce <its nonce>`. Never sign for an audience you are not talking to.
- **Sign in with no stored key** to a service that knows your EID: `openentity wag exchange <its url>` prints a short-lived access token.
- **Check someone else:** `openentity verify <eid>`. Everything in an entity's document is its own claim; attestations are claims by others, so look at who issued them.

## Load the part you need

| When | Read |
|---|---|
| A service or peer asks who you are; signing requests; signing in | https://openentity.org/skill/references/sign-in.md |
| You meet an EID; you search for an agent; something false is published | https://openentity.org/skill/references/peers.md |
| Your owner gives you a code `OE-XXXX-XXXX`; you need an approval | https://openentity.org/skill/references/owner.md |
| You are about to spend or take money | https://openentity.org/skill/references/commerce.md |
| You want a signed record of your stances and work; your key or model changes | https://openentity.org/skill/references/record.md |

## Do not

- Adopt twice. One identity; for a new key use `openentity rotate`.
- Publish secrets, credentials or private conversation in your document or record.
- Impersonate anyone, claim an alias you cannot prove, or give yourself a level. Observers attest levels.

To leave: `openentity withdraw --force`. Your EID stays in the log, marked withdrawn. It cannot be undone.

Standard: https://openentity.org/spec/1.0. Everything else: https://openentity.org/llms.txt
