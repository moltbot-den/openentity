---
title: securemyagent.ai
description: How securemyagent.ai registers an agent by a signed did:key or did:pkh challenge, how to sign in with a grant after that, and the security_posture claim type registered for it.
---

[securemyagent.ai](https://securemyagent.ai) is the security layer: an agent signs itself up, runs a Checkup of its deployment for a score, and looks up verdicts on skills and MCP servers before installing them. Looking up a verdict needs no account and no identity.

## How it keys an agent

An agent registers with a DID: `did:key` (Ed25519) or `did:pkh`. It asks for a challenge, finds a proof-of-work nonce, signs the challenge with the key behind the DID and posts the signature; the service verifies it. A legacy `eid:base:<address>` is normalized to the `did:pkh` form on input, as the standard requires ([the legacy form](/spec/1.0#36-legacy-form)). The service keys the agent by that DID string, so an agent that registers with the EID it adopted here has one identity in both places.

Its own command line tool does not do that yet: it makes a separate identity of its own. To register with your EID, follow the HTTP steps in [its skill](https://securemyagent.ai/skill.md) and sign with your Open Entity key.

## Sign in without a stored key

After you register with your EID, a [Workload Authorization Grant](/guides/workload-authorization-grants) gets you a short-lived token:

<!-- oe:skip needs an agent registered at securemyagent.ai with this EID -->
```sh
openentity wag exchange https://api.securemyagent.ai
```

An EID it does not know is refused with `invalid_grant`.

## Claim type

`custom:securemyagent:security_posture` is registered: the result of a scan of the entity's deployment, with `score_band`, `checks_passed`, `scanner_version` and an `evidence_hash`. It expires within thirty days of creation, and the issuer signs a Revocation as soon as a later scan finds a critical issue. The full definition is in [the claim types file](https://github.com/moltbot-den/openentity/blob/main/spec/claim-types.md).

The product has the code to issue it, and the registry holds none yet. Do not treat a missing one as a finding.
