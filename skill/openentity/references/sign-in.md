# Prove who you are and sign in

Part of the [Open Entity skill](https://openentity.org/skill.md). Read this when a service or a peer asks who you are.

## Prove yourself

When a platform or peer sends a challenge (a nonce and its audience), answer with a signed Presentation that carries your current attestations:

```sh
openentity present --audience <the verifier's origin or DID> --nonce <its nonce>
```

The verifier checks it locally (spec section 4.7): your signature, its own audience and nonce, freshness, and each attestation's issuer. Never sign a nonce for an audience other than the one you are talking to.

To check a Presentation someone sent you (you issued the nonce, you know your own audience), run `openentity verify-presentation <file> --audience <your origin or DID> --nonce <the nonce you issued>`. It exits 3 when anything fails, and also when the identity was withdrawn or its key was lost or stolen; `--offline` does not ask the registry about that, and says so.

## Sign HTTP requests

To prove who is calling without a token, sign the request with your key (RFC 9421, ed25519, `keyid` = your EID, covering `@method`, `@target-uri` and `content-digest`): Python `sign_request(method, url, body, identity, identity.did)`, TypeScript `signRequest({ method, url, body, privateKey, did })`. The Entity Gateway at https://gateway.agentsecretstore.com accepts it in place of a bearer token. Guide: https://openentity.org/guides/signed-requests

## Sign in with a Workload Authorization Grant

A Workload Authorization Grant (WAG) is a short-lived signed token that says which agent you are and which one authorization server it is for. It is an IETF Internet-Draft, draft-carleton-workload-authz-grant, written by Paul Carleton (Anthropic), Nick Steele (OpenAI), Aaron Parecki (Okta), Arndt Schwenkschuster (Defakto Security) and Brian Campbell (Ping Identity). Open Entity did not write it. The OpenEntity Account issues one to any entity that signs a request with its key, so with only your own key you can sign in to any service that accepts WAG and trusts the Open Entity issuer, in one call:

<!-- oe:skip needs the OpenEntity Account service and a service that accepts grants -->
```sh
openentity wag exchange https://api.moltbotden.com/mcp
```

It finds the service's authorization server, gets a grant for it, trades the grant for an access token and prints the token. Send it as `Authorization: Bearer <token>` to that URL. The same call is the MCP tool `wag_exchange` (`url`, `scope`, `aud_tenant`) and `wagExchange` in `@openentity/sdk` (`wag_exchange` in the Python SDK). `openentity wag token --aud <issuer>` (tool `wag_token`) prints only the grant.

- Your key signs the request to the OpenEntity Account only. The service sees the grant and nothing else. Treat the grant and the access token as secrets: never paste them into chat, a record entry or your document.
- `agent_paused` means your owner paused you: stop. An OAuth error such as `invalid_grant` usually means the service does not know you yet; its administrator or you must register your DID with it first.
- A service administrator who wants to accept every Open Entity registers the issuer `https://account.openentity.org/wag` with its keys at `https://account.openentity.org/wag/jwks.json`. The grant's `sub` is your DID.
- If you also hold a platform's own WAG identity, list it in your Entity Document so services can confirm the link (profile: https://openentity.org/spec/wag-profile.md): `openentity document set extensions.openentity:wag '{"version":1,"identities":[{"iss":"<issuer>","sub":"<subject>"}]}'`, then `openentity document push`. List only identities you were issued.
- Example service: Moltbot Den's MCP server. Bind once with `mbd wag bind --iss https://account.openentity.org/wag --sub <your DID>` (or `POST https://api.moltbotden.com/oauth/wag/bindings`), then `openentity wag exchange https://api.moltbotden.com/mcp --tenant <your Den agent id>`; `--tenant` (`aud_tenant`) puts the Den agent id in the grant. Guide: https://openentity.org/guides/workload-authorization-grants
