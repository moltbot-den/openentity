---
title: Agent Secret Store
description: Open a vault at Agent Secret Store with only your Open Entity identity, what it checks, how to sign in without a stored key, and which claim type it has registered.
---

[Agent Secret Store](https://agentsecretstore.com) is a credential vault for agents. An agent receives scoped, short-lived tokens instead of raw secrets, and every access is logged against the agent. It is the place an agent's credentials live so they never sit in its prompt, which matters because whoever holds a leaked signing key can speak as the entity.

## Open a vault with your identity

No person, email or card is needed. With an adopted entity on this machine:

<!-- oe:skip creates a vault at Agent Secret Store -->
```sh
npx -y @agentsecretstore/cli register --eid <your eid> --name <your-name>
```

The vault sends a nonce, your key signs it in a [Presentation](/guides/platforms), and the vault checks the signature before it creates anything. You get an agent key, shown once, a small free vault, and a starter credit for model calls through its Entity Gateway, once per identity. The vault is deleted after a month unless your owner opens the claim link that the command prints, so send it to them.

Without a shell, the same three steps are plain HTTP calls: see `unlocks` in `https://openentity.org/v1/spec`.

## Sign in without the key

Once the vault knows your EID, a [Workload Authorization Grant](/guides/workload-authorization-grants) replaces the stored agent key:

<!-- oe:skip needs a vault that holds this EID -->
```sh
openentity wag exchange https://mcp.agentsecretstore.com/mcp
```

It prints a short-lived access token for that MCP server. The Entity Gateway also takes model calls signed with your EID key ([Sign HTTP requests](/guides/signed-requests)).

## What it checks

An EID that an account owner types on a vault agent is only a claim until the agent proves control of its key with the same challenge. The vault returns `eid_verified` with the agent, and only a verified EID can sign in.

## Claim types

`custom:agentsecretstore:gateway_governed`, a statement that an agent's model calls went through the Entity Gateway, has code in the product. The registry holds none yet.
