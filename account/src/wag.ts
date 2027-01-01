// Workload Authorization Grants for any Open Entity (spec/wag-profile.md; ADR 0007 keys). WAG is an IETF Internet-Draft,
// draft-carleton-workload-authz-grant, by Paul Carleton (Anthropic), Nick Steele (OpenAI), Aaron Parecki (Okta), Arndt
// Schwenkschuster (Defakto Security) and Brian Campbell (Ping Identity). Open Entity does not author it; this file is an
// issuer that follows it. An entity that holds only its own did:key signs one RFC 9421 request and gets a grant that names it:
// `sub` and `entity` are both its EID, so a relying server that knows the profile reads its document and attestations.
// The grant is signed by the access-token KMS key and carries typ oauth-wag+jwt and iss https://<host>/wag, so it is never
// an access token: http.ts bearer() demands typ at+jwt and iss https://<host>. Replay of the request is refused by verifySigned.
import { createHash, randomBytes } from "node:crypto";
import type { Hono } from "hono";
import type { Deps } from "./app.ts";
import { bump, now } from "./db.ts";
import { fail, ipOf, json } from "./http.ts";
import { signJwt } from "./keys.ts";
import { agentSigned } from "./rfc9421.ts";
import { jwks } from "./wellknown.ts";

export const GRANT_TTL = 300;
const MAX_FIELD = 512, GRANTS_PER_HOUR = 120, PER_ADDRESS_PER_MINUTE = 60;
const TOKEN_TYPE = "urn:ietf:params:oauth:token-type:wag";

export const wagIssuer = (host: string) => `https://${host}/wag`;

/** The relying server's issuer identifier: an https URL with no query or fragment, never this service. */
export function audienceOf(v: unknown, host: string): string {
  if (typeof v !== "string" || !v || v.length > MAX_FIELD || !/^https:\/\/[\x21-\x7e]+$/.test(v) || /[?#]/.test(v)) {
    fail(400, "invalid_audience", `audience must be an https URL with no query or fragment, at most ${MAX_FIELD} characters`);
  }
  let u: URL;
  try { u = new URL(v as string); } catch { return fail(400, "invalid_audience", "audience is not a URL"); }
  if (u.username || u.password) fail(400, "invalid_audience", "audience must not carry credentials");
  // This service's own origin (any spelling of the host: case, a trailing dot, the default port) is never an audience.
  if (u.hostname.replace(/\.$/, "") === host && (u.port === "" || u.port === "443")) fail(400, "invalid_audience", "a grant for this service's own origin would be confusable with an account token");
  return v as string;
}

const REGISTRY = "https://openentity.org";

/**
 * Why the registry says this key no longer speaks for its identity, or null: the EID was withdrawn, or it was replaced by a new key
 * (rotation, migration or recovery). Both can mean the key was stolen, so its holder gets no more grants: only the current key does.
 * Refuses only on a clear answer: an EID the registry does not know may still sign in, and when the registry cannot be read the
 * grant is issued and the miss is logged, so a registry outage never locks every agent out of every product.
 */
async function retired(d: Deps, did: string): Promise<{ code: "withdrawn" | "replaced"; message: string } | null> {
  let why: string;
  try {
    const r = await (d.fetch ?? fetch)(`${REGISTRY}/v1/entities/${did}`, { headers: { accept: "application/json" }, redirect: "error", signal: AbortSignal.timeout(2000) });
    if (r.status === 404) return null;
    if (r.ok) {
      const e = await r.json() as { withdrawn?: unknown; lineage?: { successor?: unknown } };
      if (e.withdrawn === true) return { code: "withdrawn", message: "this identity was withdrawn and gets no more sign-in grants; adopt a new one" };
      if (typeof e.lineage?.successor === "string") return { code: "replaced", message: "this identity moved to a new key; ask with the key of its successor, which the registry names" };
      if (e.withdrawn === false) return null;
    }
    why = `answered ${r.status}`;
  } catch (e) { why = (e as Error).name; }
  console.warn(JSON.stringify({ wag: "registry state not checked", why }));
  return null;
}

/** An optional scope or aud_tenant: absent, or a short printable string without control characters. */
const printable = (v: unknown, name: string, re: RegExp): string | undefined => {
  if (v === undefined) return undefined;
  if (typeof v !== "string" || !v || v.length > MAX_FIELD || !re.test(v)) fail(400, "bad_request", `${name} must be 1 to ${MAX_FIELD} printable characters`);
  return v as string;
};

export function routes(app: Hono, d: Deps) {
  const issuer = wagIssuer(d.host);
  const metadata = { issuer, jwks_uri: `${issuer}/jwks.json` };
  const cache = { "cache-control": "public, max-age=600" };
  app.get("/wag/.well-known/openid-configuration", (c) => c.json(metadata, 200, cache));
  app.get("/.well-known/oauth-authorization-server/wag", (c) => c.json(metadata, 200, cache));
  app.get("/wag/jwks.json", (c) => c.json(jwks([d.keys.token]), 200, cache));

  // The agent's did:key signs this request (agentSignature): no account, no pairing, no CAPTCHA, login or payment.
  app.post("/wag/token", async (c) => {
    const { did } = await agentSigned(c, d);
    const address = createHash("sha256").update(ipOf(c)).digest("hex").slice(0, 32);
    if ((await bump(d.db, `wag-ip:${address}`, String(Math.floor(now() / 60)))) > PER_ADDRESS_PER_MINUTE) fail(429, "rate_limited", "too many grant requests from this address", { retry_after: 60 });
    const hour = Math.floor(now() / 3600);
    if ((await bump(d.db, `wag:${did}`, String(hour))) > GRANTS_PER_HOUR) fail(429, "rate_limited", `at most ${GRANTS_PER_HOUR} grants an hour per agent`, { retry_after: (hour + 1) * 3600 - now() });
    const b = await json(c);
    const aud = audienceOf(b.audience, d.host);
    const scope = printable(b.scope, "scope", /^[\x21-\x7e]+( [\x21-\x7e]+)*$/);
    const tenant = printable(b.aud_tenant, "aud_tenant", /^[\x21-\x7e]+$/);
    // An agent its owner paused gets no new grant; one this service does not know is still allowed (the grant says only that this key holder controls this DID).
    const known = await d.db.first<{ state: string }>("SELECT state FROM agents WHERE did = $1 AND state <> 'unlinked'", [did]);
    if (known?.state === "paused") fail(423, "agent_paused", "the owner paused this agent");
    const gone = await retired(d, did);
    if (gone) fail(403, gone.code, gone.message);
    const t = now();
    const grant = await signJwt(d.keys.token, { typ: "oauth-wag+jwt" }, {
      iss: issuer, sub: did, entity: did, aud, iat: t, nbf: t, exp: t + GRANT_TTL, jti: randomBytes(24).toString("base64url"),
      ...(scope ? { scope } : {}), ...(tenant ? { aud_tenant: tenant } : {}),
    });
    return c.json({ grant, issued_token_type: TOKEN_TYPE, expires_in: GRANT_TTL, issuer, subject: did, audience: aud });
  });
}
