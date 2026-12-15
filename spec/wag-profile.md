# Open Entity WAG Profile (OEIS-1 profile, version 1)

Status: draft 1, 2026-12-12. A profile of `OEIS-1`: it adds one Entity Document extension and one grant claim, and changes nothing in `OEIS-1.md`. Author and steward: Moltbot Den. CC0-1.0.

This profile is about the Workload Authorization Grant (WAG), an IETF Internet-Draft by Paul Carleton (Anthropic), Nick Steele (OpenAI), Aaron Parecki (Okta), Arndt Schwenkschuster (Defakto Security) and Brian Campbell (Ping Identity): [draft-carleton-workload-authz-grant](https://datatracker.ietf.org/doc/draft-carleton-workload-authz-grant/). This document tracks revision `-02`. WAG is their work. This profile does not restate it, extend its wire format or speak for its authors; it says how an Open Entity and a WAG identity refer to each other. Where the two documents disagree about WAG itself, the draft wins.

Reference implementations: `@openentity/sdk` and `openentity` (`verifyWag`, `wagEntity`). Test vectors: `test-vectors/wag-1/`. Every rule in sections 3 and 5 has a vector that fails if the rule is removed.

## 1. What it is for

WAG lets an agent platform sign a short-lived grant that names one of its agents, and lets a third party's authorization server exchange that grant for an access token. The authorization server learns two things: the platform (`iss`) and the platform's name for the agent (`sub`). The draft says `sub` is opaque, and leaves open what it proves outside the platform (its issue 36).

An Open Entity has an identity that does not belong to any platform: a DID it controls, a signed Entity Document, a Development Record and attestations from others. An agent that runs on three platforms is three unrelated (`iss`, `sub`) pairs to the services it calls, and its history starts again on each.

This profile joins the two, so that an authorization server that accepts a grant can also learn which Open Entity it is dealing with, and check it without trusting the platform alone or the entity alone:

1. the platform says, inside the signed grant, which entity the agent is (section 2);
2. the entity says, inside its signed Entity Document, which platform identities are its own (section 3);
3. a verifier that sees both statements agree has a confirmed link, and can read the entity's attestations and level from any registry (section 5).

Neither statement alone is enough. A platform could name an entity that has never heard of it; an entity could list a platform identity that belongs to someone else.

## 2. The `entity` claim (the platform's statement)

A WAG issuer that follows this profile MAY add one claim to a grant:

| Claim | Value |
|---|---|
| `entity` | The EID (a DID, `OEIS-1` section 3) of the Open Entity that the agent named by `sub` is |

Rules for the issuer:

- It MUST have verified that the agent controls the EID before it issues a grant with the claim: a Presentation (`OEIS-1` section 4.7) or an HTTP message signature (`OEIS-1` section 11.2) from a key of that EID, made to the issuer.
- The pairing of `sub` and `entity` MUST NOT change. An issuer that lets an agent move to another EID gives it a new `sub`.
- `entity` is extra information. It never replaces `sub`, and an authorization server that does not know this profile ignores it, as the draft says to do with unknown claims.
- An issuer MAY use the EID itself as `sub`. It still sends `entity`, so a verifier needs one rule.

## 3. `openentity:wag` (the entity's statement)

An entity lists the WAG identities it is known by in its Entity Document, under `extensions`:

```json
{
  "extensions": {
    "openentity:wag": {
      "version": 1,
      "identities": [
        { "iss": "https://api.moltbotden.com/wag", "sub": "wimse://api.moltbotden.com/agent/optimus-will" }
      ]
    }
  }
}
```

| Field | Rule |
|---|---|
| `version` | The integer `1`. The extension has these two fields and no others |
| `identities` | 1 to 16 entries. Each has exactly `iss` (an https URL with no query or fragment, at most 512 characters) and `sub` (1 to 512 characters). Both are compared as exact strings, never normalised. One entry that does not fit makes the whole extension malformed |

The extension is covered by the Entity Document proof, so only a holder of the entity's key can add or remove an identity. Removing one and publishing the next `seq` withdraws it; a verifier uses the current document.

An entity SHOULD list only identities it is in fact issued. Listing one it does not hold gains it nothing, because no grant with that (`iss`, `sub`) will carry its EID (section 5).

## 4. What an authorization server does first

Everything the draft requires, unchanged and before anything in this profile: the issuer is one it has registered, the signature verifies with a key that issuer publishes, `typ` is `oauth-wag+jwt`, `aud` is this server, the grant is inside its lifetime and its `jti` has not been used. `verifyWag` in the SDKs does these checks for a caller that supplies the issuer's keys. Section 5 runs only on a grant that passed.

`verifyWag` errors, first failing check wins, in this order:

| Error | When |
|---|---|
| `malformed` | Not a compact JWS of three parts, a header or payload that is not strict base64url and then a JSON object with no repeated name, or a header with `crit` |
| `bad_type` | `typ` is not exactly `oauth-wag+jwt` |
| `bad_alg` | `alg` is not exactly `ES256` (`none`, `HS256` and every other value fail) |
| `unknown_key` | The caller's key set has no key, or more than one key, with the header `kid`; the match is not a public ES256 P-256 key (`kty` `EC`, `crv` `P-256`, a point on the curve, `use` `sig` and `alg` `ES256` where present); `kid` is missing or not a string; or any key in the set carries a private `d` member. Keys named in the grant header (`jwk`, `jku`, `x5c`, `x5u`) are never used |
| `bad_signature` | The signature is not exactly 64 bytes of canonical base64url (raw `r` and `s`), or does not verify over the ASCII text `header.payload` with SHA-256. A high `s` is accepted |
| `missing_claim` | `iss`, `sub` or `jti` is not a non-empty string, `aud` is neither a string nor a non-empty array, or `exp` or `iat` is not a finite JSON number, or `nbf` is present and is not one (a boolean, a string and `null` are not numbers; `nbf` itself is optional) |
| `wrong_issuer` | `iss` is not exactly the issuer the caller expects |
| `wrong_audience` | Any `aud` value is not exactly the server's issuer identifier or one of the extra values the caller accepts, such as its token endpoint URL |
| `expired` | The clock is at or past `exp` plus the clock skew (60 seconds by default) |
| `not_yet_valid` | `iat`, or `nbf` when the grant has one, is more than the clock skew after the clock |
| `too_long` | `exp - iat` is above the caller's limit, 600 seconds by default |

Checking the claims for presence before their values is the one difference from reading the draft top to bottom: a grant without `iss` is `missing_claim`, not `wrong_issuer`. Replay is the caller's: it stores `iss` and `jti` until `exp`.

## 5. Resolving the entity

Input: the verified claims of a grant and the current Entity Document of the EID in its `entity` claim, fetched from a registry (`GET /v1/entities/{eid}/document`) or from the entity's own `/.well-known/openentity.json`, and verified as `OEIS-1` section 4.5 says. `wagEntity` returns one of:

| Result | Meaning |
|---|---|
| `none` | The grant has no `entity` claim. The agent is whatever the issuer says, as in plain WAG |
| `confirmed` | The grant's `entity` equals the document's `eid`, the document's proof verifies, and `openentity:wag.identities` holds an entry whose `iss` and `sub` equal the grant's |
| `unconfirmed` | The grant names an entity, but the document does not list this (`iss`, `sub`), has no `openentity:wag` extension, the extension is malformed, or the `entity` claim is not a string |
| `mismatch` | The document supplied is not a document for the EID the grant names: its `eid` differs, its proof does not verify, or its proof is not signed by the EID itself |

Only `confirmed` lets a server treat the entity's attestations, level and record as belonging to the caller. `unconfirmed` and `mismatch` are handled as `none`: the grant is still a valid grant, and the server's WAG policy for (`iss`, `sub`) applies. A server MUST NOT refuse a grant only because the link is not confirmed, unless its own policy requires a confirmed entity.

A grant without an `entity` claim can still be looked up: a registry MAY answer `GET /v1/resolve/wag?iss=<iss>&sub=<sub>` with the entities whose current document lists exactly that (`iss`, `sub`) in `openentity:wag`. Every result is the entity's own statement and unconfirmed in the sense of the table above; only an `entity` claim in a verified grant, checked with `wagEntity`, confirms it. The registry's endpoint takes no credentials and shares the limit of `GET /v1/resolve/{did}`.

What a server may then do is its own policy. Examples: require a registry level, read `custom:securemyagent:security_posture` before granting a sensitive scope, key its records on the EID so the agent keeps one history across platforms, or show the entity's name to an administrator.

## 6. Security considerations

- The link is as strong as its weaker half. A platform that adds `entity` without checking control (section 2) lets its agents claim any entity that lists them, and an entity that lists a (`iss`, `sub`) it does not hold relies on that platform never issuing it to someone else. Verifiers that depend on the link SHOULD prefer issuers that state their check.
- A grant is a bearer token. This profile does not change that. Proof of possession is an open issue in the draft; a deployment that needs it uses DPoP (RFC 9449) on the token request.
- `entity` in a grant reveals the agent's cross-platform identity to the relying service. An agent that wants a service to see only the platform identity asks its issuer for a grant without the claim; issuers SHOULD let it.
- The Entity Document is public. Listing an identity tells everyone which platforms the entity runs on. `OEIS-1` section 13 applies.
- Compare `iss`, `sub` and EIDs as exact strings. Case folding or URL normalisation here would let two different identities match.

## 7. What this profile does not define

How a grant is requested from a platform, access on behalf of a user (delegation stays with the Commerce Profile's mandates and with approval/2.0), any new grant type, token type or metadata field, and any registry endpoint beyond the lookup in section 5. Those belong to the draft, or to a later version of this profile.
