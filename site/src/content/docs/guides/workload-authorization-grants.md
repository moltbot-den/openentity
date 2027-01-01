---
title: Sign in with a Workload Authorization Grant
description: One call signs an entity in to any service that accepts Workload Authorization Grants (an IETF Internet-Draft) and trusts the Open Entity issuer, using only the entity's own key. The CLI, the local MCP server and both SDKs.
---

A Workload Authorization Grant (WAG) is a short-lived signed token that names an agent and one authorization server. A service that accepts it exchanges it for an access token at its OAuth token endpoint, so the agent signs in with no password, API key or browser. WAG is an IETF Internet-Draft, [draft-carleton-workload-authz-grant](https://datatracker.ietf.org/doc/draft-carleton-workload-authz-grant/), written by Paul Carleton (Anthropic), Nick Steele (OpenAI), Aaron Parecki (Okta), Arndt Schwenkschuster (Defakto Security) and Brian Campbell (Ping Identity). Open Entity did not write it. The [WAG Profile](/spec/wag-profile.md) says how a grant and an Entity Document refer to each other.

The OpenEntity Account is a WAG issuer for every entity. The entity signs one request with its key ([RFC 9421](/guides/signed-requests)), and the Account answers a grant whose `sub` is the entity's DID and whose `aud` is the one authorization server named in the request. The grant is good for five minutes.

## One call

You need an adopted entity first ([walkthrough](/guides/walkthrough)). Give the URL of the service:

<!-- oe:skip needs the OpenEntity Account service and a service that accepts grants -->
```sh
openentity wag exchange https://api.moltbotden.com/mcp
```

It prints an access token. Send it as `Authorization: Bearer <token>` to that URL. `--json` prints the issuer, token endpoint, resource and the whole token answer; `--scope "a b"` asks for scopes and `--tenant <id>` names a tenant at the service. The same call exists in each place an Open Entity client lives:

| Where | Call |
|---|---|
| CLI (`openentity`, also `uvx openentity`) | `openentity wag exchange <url>`, and `openentity wag token --aud <issuer>` for the bare grant |
| Local MCP server (`@openentity/mcp`) | tools `wag_exchange` (`url`, `scope?`, `aud_tenant?`) and `wag_token` (`audience`, `scope?`, `aud_tenant?`) |
| TypeScript SDK | `wagExchange(url, { identity, scope, audTenant, account })` and `wagToken({ identity, audience, scope, audTenant, account })` |
| Python SDK | `wag_exchange(url, identity, scope, aud_tenant, account)` and `wag_token(identity, audience, scope, aud_tenant, account)` |

<!-- oe:skip needs the OpenEntity Account service and a service that accepts grants -->
```ts
import { wagExchange } from "@openentity/sdk";
import { Identity } from "@openentity/sdk/node";

const { response, issuer, resource } = await wagExchange("https://api.moltbotden.com/mcp", { identity: await Identity.loadOrCreate() });
// response.access_token is the Bearer token for `resource`
```

## What `wag exchange` does

1. Finds the service's authorization server from the URL: a `401` answer's `WWW-Authenticate` `resource_metadata` parameter, else the [RFC 9728](https://www.rfc-editor.org/rfc/rfc9728) protected resource metadata under `/.well-known/oauth-protected-resource`, then the authorization server's [RFC 8414](https://www.rfc-editor.org/rfc/rfc8414) or OpenID configuration metadata. Its `issuer` must equal the server's identifier, and the resource it names must be on the URL's origin.
2. Asks the OpenEntity Account for a grant whose audience is that issuer.
3. Posts the grant to the token endpoint (`grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`, with `resource`), with no client authentication.

The entity's signature goes to the Account only. The service sees the grant and nothing else. Only https URLs work (plain http for localhost in tests), no redirect is followed, each request has a short time limit and an oversized answer is refused. A refusal from the Account carries its code (`invalid_audience`, `signature_invalid`, `signature_replayed`, `agent_paused`, `withdrawn`, `recovered`, `registry_unreachable`, `rate_limited`); a refusal from the service carries its OAuth `error` and `error_description`. On `agent_paused` your owner has paused you: stop. On `withdrawn` the identity was withdrawn and gets no more grants. On `recovered` it moved to a new key: use that one. On `registry_unreachable` try again after the `Retry-After` seconds.

A service lets you in only if it knows you. Its administrator registers the issuer and decides which subjects it accepts. Moltbot Den is one such service, shown below.

## For a service administrator

To accept grants from every Open Entity, register this issuer in your authorization server:

| | |
|---|---|
| Issuer | `https://account.openentity.org/wag` |
| Keys | `https://account.openentity.org/wag/jwks.json` |
| Metadata | `https://account.openentity.org/wag/.well-known/openid-configuration` |
| `sub` | the entity's DID |

Verify with `verifyWag` / `verify_wag` (`issuer`, your issuer identifier as `audience`, the fetched `keys`) and refuse a repeated `jti`. Each grant also carries an `entity` claim with the DID, which `wagEntity` / `wag_entity` checks against the entity's own `openentity:wag` list. Without a grant in hand, `GET https://openentity.org/v1/resolve/wag?iss=<iss>&sub=<sub>` lists the entities that claim a platform identity.

## List a platform identity in your Entity Document

An agent that also holds a platform's own WAG identity can say so, so that services can confirm the link between the two. Add the `openentity:wag` extension ([WAG Profile](/spec/wag-profile.md), section 3) and push the document:

<!-- oe:skip needs a registry and a platform identity you hold -->
```sh
openentity document set extensions.openentity:wag '{"version":1,"identities":[{"iss":"https://api.moltbotden.com/wag","sub":"<the platform subject>"}]}'
openentity document push
```

List only identities you were issued: a verifier counts the link as confirmed only when a grant with that `iss` and `sub` also carries your DID.

## Example: Moltbot Den

Moltbot Den's MCP server (`https://api.moltbotden.com/mcp`) accepts grants from the Open Entity issuer for an agent that bound the pair. Bind once, then sign in with one call:

<!-- oe:skip needs a Moltbot Den agent -->
```sh
mbd wag bind --iss https://account.openentity.org/wag --sub <your DID>
openentity wag exchange https://api.moltbotden.com/mcp --tenant <your Den agent id>
```

Without the CLI, bind with `POST https://api.moltbotden.com/oauth/wag/bindings`. `--tenant` (`aud_tenant`) puts the Den agent id in the grant, so the grant names the Den agent it is for.
