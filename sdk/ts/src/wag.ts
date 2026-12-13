// Workload Authorization Grants (spec/wag-profile.md): verify a grant for an authorization server, and resolve the Open Entity it names.
// WAG is an IETF Internet-Draft, draft-carleton-workload-authz-grant (tracking -02), by Paul Carleton (Anthropic), Nick Steele (OpenAI),
// Aaron Parecki (Okta), Arndt Schwenkschuster (Defakto Security) and Brian Campbell (Ping Identity). Open Entity does not author it;
// this file implements the checks an authorization server runs on a grant and the profile's link between a grant and an Entity Document.
// test/wag.test.ts runs test-vectors/wag-1; sdk/python runs the same file.
import { p256 } from "@noble/curves/nist.js";
import { parseJson, concat, verifyObject, type Resolver } from "./core.ts";
import { Fail, fail, isObj, b64u } from "./owner.ts";
import { OpenEntityError } from "./errors.ts";
import { agentCall, baseOf, keyOf, type Signer } from "./agent.ts";

type Obj = Record<string, unknown>;

export type WagError = "malformed" | "bad_type" | "bad_alg" | "unknown_key" | "bad_signature" | "wrong_issuer" | "wrong_audience" | "expired" | "not_yet_valid" | "too_long" | "missing_claim";
export interface WagClaims { iss: string; sub: string; aud: string | string[]; exp: number; iat: number; jti: string; entity?: unknown; [claim: string]: unknown }
export type WagResult = { ok: true; claims: WagClaims; header: Obj } | { ok: false; error: WagError; message: string };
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

const finite = (v: unknown): v is number => typeof v === "number" && Number.isFinite(v);
const str = (v: unknown): v is string => typeof v === "string" && v.length > 0;

function decode(part: string, what: string): Obj {
  const b = b64u(part);
  if (!b) fail("malformed", `${what} is not strict base64url`);
  let v: unknown;
  try {
    v = parseJson(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(b!));
  } catch {
    fail("malformed", `${what} is not JSON`);
  }
  if (!isObj(v)) fail("malformed", `${what} must be a JSON object`);
  return v as Obj;
}

/** The selected key as an uncompressed point, or null when it is not a public ES256 P-256 key. */
function point(k: Obj): Uint8Array | null {
  if (k.kty !== "EC" || k.crv !== "P-256" || (k.use !== undefined && k.use !== "sig") || (k.alg !== undefined && k.alg !== "ES256")) return null;
  const x = b64u(k.x), y = b64u(k.y);
  if (x?.length !== 32 || y?.length !== 32) return null;
  try {
    const pub = concat(Uint8Array.of(4), x, y);
    p256.Point.fromBytes(pub).assertValidity();
    return pub;
  } catch {
    return null;
  }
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
export function verifyWag(grant: unknown, o: WagOptions): WagResult {
  try {
    if (typeof grant !== "string") fail("malformed", "grant must be a compact JWS string");
    const parts = (grant as string).split(".");
    if (parts.length !== 3) fail("malformed", "a compact JWS has three parts");
    const header = decode(parts[0], "header"), claims = decode(parts[1], "payload");
    if (header.typ !== "oauth-wag+jwt") fail("bad_type", `typ ${String(header.typ)} is not oauth-wag+jwt`);
    if (header.alg !== "ES256") fail("bad_alg", `alg ${String(header.alg)} is not ES256`);
    if (header.crit !== undefined) fail("malformed", "crit extensions are not supported");
    const keys = Array.isArray(o.keys) ? o.keys : [];
    const hit = typeof header.kid === "string" ? keys.filter((k) => isObj(k) && k.kid === header.kid) : [];
    if (keys.some((k) => isObj(k) && "d" in k)) fail("unknown_key", "the key set contains a private key");
    const pub = hit.length === 1 ? point(hit[0] as Obj) : null;
    if (!pub) fail("unknown_key", "kid does not select exactly one ES256 P-256 public key");
    const sig = b64u(parts[2]);
    const msg = new TextEncoder().encode(`${parts[0]}.${parts[1]}`);
    let good = false;
    try { good = sig?.length === 64 && p256.verify(sig, msg, pub!, { prehash: true, lowS: false, format: "compact" }); } catch { /* an invalid point or signature is a bad signature */ }
    if (!good) fail("bad_signature", "the ES256 signature does not verify");

    const c = claims as WagClaims;
    const aud = c.aud;
    for (const k of ["iss", "sub", "jti"] as const) if (!str(c[k])) fail("missing_claim", `${k} must be a non-empty string`);
    if (!(str(aud) || (Array.isArray(aud) && aud.length > 0))) fail("missing_claim", "aud must be a string or a non-empty array");
    for (const k of ["exp", "iat"] as const) if (!finite(c[k])) fail("missing_claim", `${k} must be a finite number`);
    if (c.nbf !== undefined && !finite(c.nbf)) fail("missing_claim", "nbf must be a finite number when present");
    const now = o.now ?? Math.floor(Date.now() / 1000), skew = o.clockSkew ?? 60, maxLife = o.maxLifetime ?? 600;
    if (c.iss !== o.issuer) fail("wrong_issuer", `iss ${c.iss} is not ${o.issuer}`);
    const accepted = [o.audience, ...(o.audiences ?? [])];
    if (![aud].flat().every((a) => accepted.includes(a as string))) fail("wrong_audience", "aud names a server other than this one");
    if (now >= c.exp + skew) fail("expired", "the grant expired");
    if (c.iat > now + skew) fail("not_yet_valid", "the grant is issued in the future");
    if (c.nbf !== undefined && (c.nbf as number) > now + skew) fail("not_yet_valid", "the grant is not valid yet (nbf)");
    if (c.exp - c.iat > maxLife) fail("too_long", `the grant lives longer than ${maxLife} seconds`);
    return { ok: true, claims: c, header };
  } catch (x) {
    if (x instanceof Fail) return { ok: false, error: x.code as WagError, message: x.message };
    throw x;
  }
}

export type WagEntityResult = { result: "none" | "unconfirmed" | "mismatch" } | { result: "confirmed"; eid: string };

const codepoints = (s: string) => [...s].length;
/** The `openentity:wag` extension's identities (profile section 3), or null when the extension is malformed in any way. */
function wagIdentities(ext: unknown): { iss: string; sub: string }[] | null {
  if (!isObj(ext) || Object.keys(ext).length !== 2 || ext.version !== 1 || !Array.isArray(ext.identities)) return null;
  const ids = ext.identities;
  if (ids.length < 1 || ids.length > 16) return null;
  for (const i of ids) {
    if (!isObj(i) || Object.keys(i).length !== 2 || typeof i.iss !== "string" || typeof i.sub !== "string") return null;
    if (!/^https:\/\/[\x21-\x7e]+$/.test(i.iss) || /[?#]/.test(i.iss) || i.iss.length > 512) return null;
    if (codepoints(i.sub) < 1 || codepoints(i.sub) > 512) return null;
  }
  return ids as { iss: string; sub: string }[];
}

/**
 * Profile section 5: does the Entity Document of the grant's `entity` claim list this grant's (iss, sub)?
 * `claims` come from a verified grant (verifyWag); `document` is the entity's current Entity Document, already parsed; `resolver`
 * is passed to verifyObject (did:key and did:pkh resolve offline, did:web needs one). Returns `none` (no `entity` claim),
 * `confirmed` (with the `eid`), `unconfirmed` (no listing, no extension, a malformed extension, or a non-string `entity`) or
 * `mismatch` (the document is for another EID, or its proof does not verify with the EID as signer). Exact string comparison only.
 */
export async function wagEntity(claims: Obj, document: unknown, resolver?: Resolver): Promise<WagEntityResult> {
  if (claims.entity === undefined) return { result: "none" };
  if (typeof claims.entity !== "string" || typeof claims.iss !== "string" || typeof claims.sub !== "string") return { result: "unconfirmed" };
  if (!isObj(document) || document.eid !== claims.entity) return { result: "mismatch" };
  const v = await verifyObject(document as { proof?: never }, resolver);
  if (!v.ok || v.signer !== document.eid) return { result: "mismatch" };
  const ids = wagIdentities(isObj(document.extensions) ? document.extensions["openentity:wag"] : undefined);
  return ids?.some((i) => i.iss === claims.iss && i.sub === claims.sub) ? { result: "confirmed", eid: claims.entity } : { result: "unconfirmed" };
}

// ---------------------------------------------------------------- the client: get a grant, sign in to a service with it

/** The Open Entity issuer's answer to POST /wag/token (account/openapi.yaml). */
export interface WagToken { grant: string; issued_token_type: string; expires_in: number; issuer: string; subject: string; audience: string }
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

/** https, or http for localhost and 127.0.0.1 (tests). No credentials in the URL. */
function secure(raw: string, what: string, code: "invalid_input" | "discovery_failed"): URL {
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    throw new OpenEntityError(code, `${what} is not a URL`);
  }
  const local = u.protocol === "http:" && (u.hostname === "localhost" || u.hostname === "127.0.0.1");
  if ((u.protocol !== "https:" && !local) || u.username || u.password) throw new OpenEntityError(code, `${what} must be an https URL without credentials (${u.origin})`);
  return u;
}

/**
 * Asks the OpenEntity Account service for a Workload Authorization Grant (spec/wag-profile.md) for this entity: one request
 * signed with its key (RFC 9421, POST /wag/token). The grant names the entity as `sub`, carries the `entity` claim and is good for
 * `audience` only, for 300 seconds. Errors carry the service's code: `invalid_audience`, `signature_invalid`, `signature_replayed`,
 * `agent_paused`, `rate_limited` (with `retryAfter`). WAG is draft-carleton-workload-authz-grant, by others (see the top of this file).
 */
export async function wagToken(o: WagTokenOptions): Promise<WagToken> {
  if (typeof o.audience !== "string" || !o.audience) throw new OpenEntityError("invalid_input", "audience is the relying authorization server's issuer URL");
  const base = secure(baseOf(o.account), "account", "invalid_input").href.replace(/\/+$/, "");
  const r = await agentCall(keyOf(o.identity), base, "POST", "/wag/token", {
    audience: o.audience, ...(o.scope ? { scope: o.scope } : {}), ...(o.audTenant ? { aud_tenant: o.audTenant } : {}),
  });
  if (typeof r?.grant !== "string") throw new OpenEntityError("account_error", "the account service answered without a grant");
  return r as WagToken;
}

const MAX_BODY = 1_048_576, TIMEOUT = 10_000;

/** One plain request to a relying service: no entity headers by construction, no redirect followed, 10 s, at most 1 MiB. */
async function plain(url: string, init: { method?: string; body?: string; headers?: Record<string, string> } = {}): Promise<{ status: number; headers: Headers; text: string }> {
  try {
    const r = await fetch(url, { method: init.method ?? "GET", body: init.body, headers: { accept: "application/json", ...init.headers }, redirect: "manual", signal: AbortSignal.timeout(TIMEOUT) });
    const chunks: Uint8Array[] = [];
    let size = 0;
    if (r.body) for await (const c of r.body as unknown as AsyncIterable<Uint8Array>) {
      if ((size += c.length) > MAX_BODY) { void r.body.cancel().catch(() => {}); throw new OpenEntityError("discovery_failed", `${url} answered more than ${MAX_BODY} bytes`); }
      chunks.push(c);
    }
    return { status: r.status, headers: r.headers, text: new TextDecoder().decode(concat(...chunks)) };
  } catch (e) {
    if (e instanceof OpenEntityError) throw e;
    throw new OpenEntityError("discovery_failed", `cannot reach ${url}: ${(e as Error).message}`);
  }
}

/** The JSON object at `url`, or undefined when it answers anything but 200 (a 3xx included: redirects are never followed). */
async function document(url: string): Promise<Obj | undefined> {
  const r = await plain(url);
  if (r.status !== 200) return undefined;
  try {
    const v = parseJson(r.text);
    if (isObj(v)) return v as Obj;
  } catch { /* falls through */ }
  throw new OpenEntityError("discovery_failed", `${url} is not a JSON object`);
}

const metadataFrom = (challenge: string | null) => challenge?.match(/resource_metadata\s*=\s*"([^"]*)"/i)?.[1];

/** RFC 9728 then RFC 8414 (or OpenID configuration): who authorizes sign-in to `url`, and where its token endpoint is. */
async function discover(url: string): Promise<{ issuer: string; tokenEndpoint: string; resource: string }> {
  const target = secure(url, "url", "invalid_input");
  const probe = await plain(target.href);
  const hinted = probe.status === 401 ? metadataFrom(probe.headers.get("www-authenticate")) : undefined;
  const path = target.pathname === "/" ? "" : target.pathname;
  const candidates = [
    ...(hinted ? [secure(hinted, "resource_metadata", "discovery_failed").href] : []),
    `${target.origin}/.well-known/oauth-protected-resource${path}`,
    `${target.origin}/.well-known/oauth-protected-resource`,
  ];
  let prm: Obj | undefined;
  for (const c of candidates) if ((prm = await document(c))) break;
  if (!prm) throw new OpenEntityError("discovery_failed", `${target.origin} publishes no OAuth protected resource metadata (RFC 9728)`);
  const servers = prm.authorization_servers, first = Array.isArray(servers) ? servers[0] : undefined;
  if (typeof first !== "string") throw new OpenEntityError("discovery_failed", "the protected resource metadata names no authorization server");
  if (typeof prm.resource !== "string" || secure(prm.resource, "resource", "discovery_failed").origin !== target.origin) {
    throw new OpenEntityError("verification_failed", `the metadata's resource ${String(prm.resource)} is not on ${target.origin}`);
  }
  const issuer = secure(first, "authorization server", "discovery_failed");
  const ipath = issuer.pathname === "/" ? "" : issuer.pathname;
  let meta: Obj | undefined;
  for (const m of [`${issuer.origin}/.well-known/oauth-authorization-server${ipath}`, `${first.replace(/\/+$/, "")}/.well-known/openid-configuration`]) if ((meta = await document(m))) break;
  if (!meta) throw new OpenEntityError("discovery_failed", `${first} publishes no authorization server metadata (RFC 8414)`);
  if (meta.issuer !== first) throw new OpenEntityError("verification_failed", `the metadata's issuer ${String(meta.issuer)} is not the authorization server ${first}`);
  if (typeof meta.token_endpoint !== "string") throw new OpenEntityError("discovery_failed", "the authorization server metadata has no token_endpoint");
  return { issuer: first, tokenEndpoint: secure(meta.token_endpoint, "token_endpoint", "discovery_failed").href, resource: prm.resource };
}

export interface WagExchange {
  /** The token endpoint's answer: `access_token`, `token_type`, `expires_in` and whatever else the service adds. */
  response: { access_token: string; token_type?: string; expires_in?: number; scope?: string; [field: string]: unknown };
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
export async function wagExchange(url: string, o: Omit<WagTokenOptions, "audience">): Promise<WagExchange> {
  const found = await discover(url);
  const { grant } = await wagToken({ ...o, audience: found.issuer });
  const form = new URLSearchParams({ grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer", assertion: grant, resource: found.resource });
  if (o.scope) form.set("scope", o.scope);
  const r = await plain(found.tokenEndpoint, { method: "POST", body: form.toString(), headers: { "content-type": "application/x-www-form-urlencoded" } });
  let body: any;
  try {
    body = JSON.parse(r.text);
  } catch { /* not JSON */ }
  if (r.status !== 200) {
    const e = new OpenEntityError(typeof body?.error === "string" ? body.error : "token_error", String(body?.error_description ?? `the token endpoint answered ${r.status}`), r.status);
    throw e;
  }
  if (typeof body?.access_token !== "string") throw new OpenEntityError("token_error", "the token endpoint answered without an access_token", r.status);
  return { response: body, issuer: found.issuer, tokenEndpoint: found.tokenEndpoint, resource: found.resource };
}
