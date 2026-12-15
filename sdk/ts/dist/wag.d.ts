import { type Resolver } from "./core.ts";
import { type Signer } from "./agent.ts";
type Obj = Record<string, unknown>;
export type WagError = "malformed" | "bad_type" | "bad_alg" | "unknown_key" | "bad_signature" | "wrong_issuer" | "wrong_audience" | "expired" | "not_yet_valid" | "too_long" | "missing_claim";
export interface WagClaims {
    iss: string;
    sub: string;
    aud: string | string[];
    exp: number;
    iat: number;
    jti: string;
    entity?: unknown;
    [claim: string]: unknown;
}
export type WagResult = {
    ok: true;
    claims: WagClaims;
    header: Obj;
} | {
    ok: false;
    error: WagError;
    message: string;
};
export interface WagOptions {
    /** The exact `iss` the server has registered for this issuer. */
    issuer: string;
    /** This server's issuer identifier. Every `aud` value must equal it or one of `audiences`. */
    audience: string;
    /** Other values this server accepts in `aud`, such as its token endpoint URL. */
    audiences?: string[];
    /** The issuer's JWKS `keys` array (public P-256 JWKs with `kid`), fetched by the caller. A key in the grant header is never used. */
    keys: unknown;
    /** Unix seconds; defaults to the current time. */
    now?: number;
    /** Longest `exp - iat` accepted, in seconds. Default 600. */
    maxLifetime?: number;
    /** Seconds of clock difference tolerated at `exp` and `iat`. Default 60. */
    clockSkew?: number;
}
/**
 * Verifies a Workload Authorization Grant (a compact JWS, ES256, `typ` `oauth-wag+jwt`) for the authorization server `audience`,
 * against the issuer's JWKS that the caller fetched. Checks run in this order and the first failure is returned:
 * malformed, bad_type, bad_alg, unknown_key, bad_signature, missing_claim, wrong_issuer, wrong_audience, expired, not_yet_valid, too_long.
 * `nbf` is optional; when present it must be a finite number (else missing_claim) and, like `iat`, a value more than `clockSkew` in the future is not_yet_valid.
 * Only the key selected by the header `kid` is used; `jwk`, `jku`, `x5c` and `x5u` in the header are ignored. A JWKS in which any key carries
 * a private `d` member is refused (`unknown_key`), as is one whose `kid` match is not exactly one ES256 P-256 public key.
 * Replay is the caller's job: store `iss` and `jti` until `exp` and refuse a repeat. The grant is a bearer token.
 * WAG is draft-carleton-workload-authz-grant (IETF Internet-Draft, tracking -02); this implements spec/wag-profile.md section 4.
 */
export declare function verifyWag(grant: unknown, o: WagOptions): WagResult;
export type WagEntityResult = {
    result: "none" | "unconfirmed" | "mismatch";
} | {
    result: "confirmed";
    eid: string;
};
/**
 * Profile section 5: does the Entity Document of the grant's `entity` claim list this grant's (iss, sub)?
 * `claims` come from a verified grant (verifyWag); `document` is the entity's current Entity Document, already parsed; `resolver`
 * is passed to verifyObject (did:key and did:pkh resolve offline, did:web needs one). Returns `none` (no `entity` claim),
 * `confirmed` (with the `eid`), `unconfirmed` (no listing, no extension, a malformed extension, or a non-string `entity`) or
 * `mismatch` (the document is for another EID, or its proof does not verify with the EID as signer). Exact string comparison only.
 */
export declare function wagEntity(claims: Obj, document: unknown, resolver?: Resolver): Promise<WagEntityResult>;
/** The Open Entity issuer's answer to POST /wag/token (account/openapi.yaml). */
export interface WagToken {
    grant: string;
    issued_token_type: string;
    expires_in: number;
    issuer: string;
    subject: string;
    audience: string;
}
export interface WagTokenOptions {
    identity: Signer;
    /** The relying authorization server's issuer identifier (https). The grant is good for that server only. */
    audience: string;
    /** Space-separated scopes. */
    scope?: string;
    /** Names a tenant at the relying service (for Moltbot Den, the Den agent id). */
    audTenant?: string;
    /** The OpenEntity Account service. Default https://account.openentity.org. */
    account?: string;
}
/**
 * Asks the OpenEntity Account service for a Workload Authorization Grant (spec/wag-profile.md) for this entity: one request
 * signed with its key (RFC 9421, POST /wag/token). The grant names the entity as `sub`, carries the `entity` claim and is good for
 * `audience` only, for 300 seconds. Errors carry the service's code: `invalid_audience`, `signature_invalid`, `signature_replayed`,
 * `agent_paused`, `rate_limited` (with `retryAfter`). WAG is draft-carleton-workload-authz-grant, by others (see the top of this file).
 */
export declare function wagToken(o: WagTokenOptions): Promise<WagToken>;
export interface WagExchange {
    /** The token endpoint's answer: `access_token`, `token_type`, `expires_in` and whatever else the service adds. */
    response: {
        access_token: string;
        token_type?: string;
        expires_in?: number;
        scope?: string;
        [field: string]: unknown;
    };
    issuer: string;
    tokenEndpoint: string;
    resource: string;
}
/**
 * Signs in to a service that accepts Workload Authorization Grants, with only this entity's key: finds the service's
 * authorization server from `url` (a 401 `WWW-Authenticate` `resource_metadata`, else RFC 9728 well-known documents, then RFC 8414 or
 * OpenID configuration; its `issuer` must equal the server's identifier and its `resource` must be on `url`'s origin), gets a grant
 * from the OpenEntity Account with that issuer as audience (`wagToken`), and posts it to the token endpoint
 * (`urn:ietf:params:oauth:grant-type:jwt-bearer`, `resource`). The entity's signature headers go to the account service only; the
 * relying service sees the grant and nothing else. https only (http for localhost), no redirect is followed, 10 s per request,
 * at most 1 MiB per answer. An OAuth refusal throws with `code` = its `error` and `message` = its `error_description`.
 */
export declare function wagExchange(url: string, o: Omit<WagTokenOptions, "audience">): Promise<WagExchange>;
export {};
