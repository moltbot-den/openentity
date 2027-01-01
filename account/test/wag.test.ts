import { buildDocument, generateKeyPair, signObject, signRequest, verifyWag, wagEntity, type KeyPair } from "@openentity/sdk";
import { jwtVerify, importJWK } from "jose";
import { afterEach, expect, test, vi } from "vitest";
import { createApp } from "../src/app.ts";
import { HOST, ORIGIN, caller, testDeps } from "./helpers.ts";

const d = await testDeps();
const app = createApp(d), call = caller(app);
const ISS = `${ORIGIN}/wag`, AUD = "https://rs.example.test";

/** POST /wag/token signed by `kp` (agentSignature). */
const ask = async (kp: KeyPair, body: unknown, o: { nonce?: string; headers?: Record<string, string> } = {}) => {
  const raw = typeof body === "string" ? body : JSON.stringify(body);
  const h = await signRequest({ method: "POST", url: `${ORIGIN}/wag/token`, body: new TextEncoder().encode(raw), privateKey: kp, did: kp.did, nonce: o.nonce });
  return call("POST", "/wag/token", raw, { ...h, ...o.headers });
};
const jwks = async () => (await call("GET", "/wag/jwks.json")).body.keys;
const claimsOf = (jws: string) => JSON.parse(Buffer.from(jws.split(".")[1], "base64url").toString());
const headerOf = (jws: string) => JSON.parse(Buffer.from(jws.split(".")[0], "base64url").toString());

afterEach(() => vi.useRealTimers());

test("discovery: the issuer is /wag, equal to iss in both metadata locations, and the key set is the token key", async () => {
  const a = (await call("GET", "/wag/.well-known/openid-configuration")).body;
  const b = (await call("GET", "/.well-known/oauth-authorization-server/wag")).body;
  expect(a).toEqual({ issuer: ISS, jwks_uri: `${ISS}/jwks.json` });
  expect(b).toEqual(a);
  expect(await jwks()).toEqual((await call("GET", "/.well-known/jwks.json")).body.keys);
  expect(a.issuer).not.toBe((await call("GET", "/.well-known/openid-configuration")).body.issuer);
});

test("a did:key holder with no account gets a grant that verifyWag accepts with the published keys", async () => {
  const kp = await generateKeyPair();
  const r = await ask(kp, { audience: AUD, scope: "read write", aud_tenant: "t-1" });
  expect(r.status).toBe(200);
  expect(r.body).toMatchObject({ issued_token_type: "urn:ietf:params:oauth:token-type:wag", expires_in: 300, issuer: ISS, subject: kp.did, audience: AUD });
  const g = r.body.grant as string;
  expect(headerOf(g)).toMatchObject({ typ: "oauth-wag+jwt", alg: "ES256", kid: d.keys.token.kid });
  const c = claimsOf(g);
  expect(c).toMatchObject({ iss: ISS, sub: kp.did, entity: kp.did, aud: AUD, scope: "read write", aud_tenant: "t-1" });
  expect(c.exp - c.iat).toBe(300);
  expect(c.nbf).toBe(c.iat);
  expect(c.jti.length).toBeGreaterThanOrEqual(32);
  expect(c).not.toHaveProperty("nickname");
  const v = verifyWag(g, { issuer: ISS, audience: AUD, keys: await jwks() });
  expect(v).toMatchObject({ ok: true });
  // A fresh grant has its own jti.
  expect(claimsOf((await ask(kp, { audience: AUD })).body.grant).jti).not.toBe(c.jti);
});

test("wagEntity: confirmed for a document that lists (iss, sub), unconfirmed for one that does not", async () => {
  const kp = await generateKeyPair();
  const grant = (await ask(kp, { audience: AUD })).body.grant;
  const v = verifyWag(grant, { issuer: ISS, audience: AUD, keys: await jwks() });
  if (!v.ok) throw new Error(v.message);
  const doc = async (identities?: unknown) => signObject({ ...buildDocument({ kp, name: "Wag Test", description: "A test entity." }), ...(identities ? { extensions: { "openentity:wag": { version: 1, identities } } } : {}) }, kp);
  expect(await wagEntity(v.claims, await doc([{ iss: ISS, sub: kp.did }]))).toEqual({ result: "confirmed", eid: kp.did });
  expect(await wagEntity(v.claims, await doc([{ iss: ISS, sub: "did:key:z6MkOther" }]))).toEqual({ result: "unconfirmed" });
  expect(await wagEntity(v.claims, await doc())).toEqual({ result: "unconfirmed" });
});

test("a grant is never an account access token: another typ and another issuer, so the owner bearer check refuses it", async () => {
  const kp = await generateKeyPair();
  const g = (await ask(kp, { audience: AUD })).body.grant as string;
  expect(headerOf(g).typ).not.toBe("at+jwt");
  expect(claimsOf(g).iss).not.toBe(ORIGIN);
  expect((await call("GET", "/v1/me", undefined, { authorization: `Bearer ${g}` })).status).toBe(401);
  // Even with the key shared, jose agrees: the access-token verification (typ at+jwt, iss origin) fails.
  const key = await importJWK({ ...d.keys.token.jwk, alg: "ES256" });
  await expect(jwtVerify(g, key, { issuer: ORIGIN, audience: `did:web:${HOST}`, typ: "at+jwt" })).rejects.toThrow();
});

test("proof guard: no signature, a signature over another body, and a signature by another key are refused", async () => {
  const kp = await generateKeyPair(), other = await generateKeyPair();
  expect((await call("POST", "/wag/token", { audience: AUD })).body.error).toBe("signature_invalid");
  // Signed for one audience, sent with another: the content digest no longer matches.
  const h = await signRequest({ method: "POST", url: `${ORIGIN}/wag/token`, body: new TextEncoder().encode(JSON.stringify({ audience: AUD })), privateKey: kp, did: kp.did });
  const swapped = await call("POST", "/wag/token", JSON.stringify({ audience: "https://evil.example.test" }), h);
  expect(swapped).toMatchObject({ status: 401, body: { error: "signature_invalid", message: "digest_mismatch" } });
  // A key that signs as someone else's DID: the signature does not verify.
  const forged = await signRequest({ method: "POST", url: `${ORIGIN}/wag/token`, body: new TextEncoder().encode(JSON.stringify({ audience: AUD })), privateKey: other, did: kp.did });
  expect((await call("POST", "/wag/token", JSON.stringify({ audience: AUD }), forged)).status).toBe(401);
  // Signed for another URL.
  const wrongUrl = await signRequest({ method: "POST", url: `${ORIGIN}/v1/pair`, body: new TextEncoder().encode(JSON.stringify({ audience: AUD })), privateKey: kp, did: kp.did });
  expect((await call("POST", "/wag/token", JSON.stringify({ audience: AUD }), wrongUrl)).status).toBe(401);
});

test("replay guard: the same signed request is accepted once", async () => {
  const kp = await generateKeyPair();
  const raw = JSON.stringify({ audience: AUD });
  const h = await signRequest({ method: "POST", url: `${ORIGIN}/wag/token`, body: new TextEncoder().encode(raw), privateKey: kp, did: kp.did });
  expect((await call("POST", "/wag/token", raw, h)).status).toBe(200);
  expect((await call("POST", "/wag/token", raw, h))).toMatchObject({ status: 401, body: { error: "signature_replayed" } });
});

test("audience guard: this service's own origin in any spelling, non-https, a query, a fragment, credentials, an oversized or missing value", async () => {
  const kp = await generateKeyPair();
  const bad = [
    ORIGIN, `${ORIGIN}/`, `${ORIGIN}/wag`, `${ORIGIN}/anything`, `https://${HOST.toUpperCase()}`, `https://${HOST}.`, `https://${HOST}:443/x`,
    "http://rs.example.test", "did:web:rs.example.test", "https://rs.example.test?x=1", "https://rs.example.test#f", "https://user:pw@rs.example.test",
    `https://rs.example.test/${"a".repeat(600)}`, "https://rs example.test", "", 5, null, ["https://rs.example.test"],
  ];
  for (const audience of bad) expect(await ask(kp, { audience }), JSON.stringify(audience)).toMatchObject({ status: 400, body: { error: "invalid_audience" } });
  expect((await ask(kp, {})).body.error).toBe("invalid_audience");
  expect((await ask(kp, { audience: "https://rs.example.test:8443/issuer" })).status).toBe(200);
});

test("scope and aud_tenant: oversized, non-string and control characters are refused", async () => {
  const kp = await generateKeyPair();
  for (const body of [{ scope: "a".repeat(513) }, { scope: 7 }, { scope: "a\nb" }, { scope: "a  b" }, { scope: "" }, { aud_tenant: "a b" }, { aud_tenant: "x".repeat(513) }, { aud_tenant: ["t"] }]) {
    expect(await ask(kp, { audience: AUD, ...body }), JSON.stringify(body)).toMatchObject({ status: 400, body: { error: "bad_request" } });
  }
  expect((await ask(kp, { audience: AUD, scope: "a".repeat(512) })).status).toBe(200);
});

test("a paused agent gets no grant, an unlinked or unknown one does", async () => {
  const kp = await generateKeyPair(), unlinked = await generateKeyPair();
  const row = (did: string, state: string) => d.db.run(
    "INSERT INTO agents (did, account_id, owner_did, permissions, perm_seq, state, pause_seq, link_epoch, paired_at) VALUES ($1, 'acct_x', 'did:web:owner', '[]', 0, $2, 0, 0, 1)", [did, state]);
  await d.db.run("INSERT INTO accounts (id, app_account_token, created_at) VALUES ('acct_x', $1, 1)", [crypto.randomUUID()]);
  await row(kp.did, "paused");
  expect(await ask(kp, { audience: AUD })).toMatchObject({ status: 423, body: { error: "agent_paused" } });
  await d.db.run("UPDATE agents SET state = 'active' WHERE did = $1", [kp.did]);
  expect((await ask(kp, { audience: AUD })).status).toBe(200);
  await row(unlinked.did, "unlinked");
  expect((await ask(unlinked, { audience: AUD })).status).toBe(200);
});

test("a withdrawn or replaced identity gets no grant; an unknown one does, and so does everyone when the registry cannot be read (logged)", async () => {
  const kp = await generateKeyPair(), log = vi.spyOn(console, "warn").mockImplementation(() => {});
  const asked: string[] = [], before = d.fetch;
  const registry = (answer: () => Response | Promise<Response>) => { d.fetch = (async (u: RequestInfo | URL) => { asked.push(String(u)); return answer(); }) as typeof fetch; };
  try {
    registry(() => Response.json({ eid: kp.did, withdrawn: true }));
    const r = await ask(kp, { audience: AUD });
    expect(r).toMatchObject({ status: 403, body: { error: "withdrawn" } });
    expect(r.text).not.toContain("grant\":");
    expect(asked).toEqual([`https://openentity.org/v1/entities/${kp.did}`]);
    // After a recovery the old, possibly stolen key gets nothing; the new key does. A live entity has lineage too, with no successor.
    registry(() => Response.json({ eid: kp.did, withdrawn: false, lineage: { previous: null, successor: "did:key:z6MkNew", successor_link: { basis: "recovery" } } }));
    expect(await ask(kp, { audience: AUD })).toMatchObject({ status: 403, body: { error: "replaced" } });
    registry(() => Response.json({ eid: kp.did, withdrawn: false, lineage: { previous: "did:key:z6MkOld", successor: null } }));
    expect((await ask(kp, { audience: AUD })).status).toBe(200);
    registry(() => Response.json({ error: "entity_not_found" }, { status: 404 }));
    expect((await ask(kp, { audience: AUD })).status).toBe(200);
    expect(log).not.toHaveBeenCalled();
    for (const broken of [() => new Response("down", { status: 503 }), () => Response.json({}), () => new Response("<html>"), () => Promise.reject(new Error("no route"))]) {
      log.mockClear();
      registry(broken);
      expect((await ask(kp, { audience: AUD })).status).toBe(200);
      expect(log.mock.calls.flat().join()).toContain("registry state not checked");
      expect(log.mock.calls.flat().join()).not.toContain(kp.did); // logs hold no identifier
    }
  } finally { d.fetch = before; log.mockRestore(); }
});

test("rate limit: 120 grants an hour per agent, then 429 with Retry-After; another agent is unaffected", async () => {
  // Pin the clock mid-hour: a seeded hour and a grant that straddle the hour boundary land in two windows.
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(new Date(Math.floor(Date.now() / 3600_000) * 3600_000 + 1800_000));
  const kp = await generateKeyPair(), other = await generateKeyPair();
  await d.db.run("DELETE FROM rate_events");
  const hour = String(Math.floor(Date.now() / 3600_000));
  await d.db.run("INSERT INTO rate_events (key, window_start, count) VALUES ($1, $2, 120)", [`wag:${kp.did}`, hour]);
  const r = await ask(kp, { audience: AUD });
  expect(r).toMatchObject({ status: 429, body: { error: "rate_limited" } });
  expect(Number(r.headers.get("retry-after"))).toBeGreaterThan(0);
  expect((await ask(other, { audience: AUD })).status).toBe(200);
});

test("rate limit: 60 requests a minute per address", async () => {
  await d.db.run("DELETE FROM rate_events");
  const kp = await generateKeyPair();
  await d.db.run("INSERT INTO rate_events (key, window_start, count) SELECT 'wag-ip:' || substr(encode(sha256(convert_to($1, 'UTF8')), 'hex'), 1, 32), $2, 60", ["203.0.113.7", String(Math.floor(Date.now() / 60_000))]);
  expect((await ask(kp, { audience: AUD })).body.error).toBe("rate_limited");
});
