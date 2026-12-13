import { type Resolver } from "./core.ts";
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
export {};
