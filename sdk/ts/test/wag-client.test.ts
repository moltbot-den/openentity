// wagToken and wagExchange against real local servers: a fake OpenEntity Account (checks every RFC 9421 signature) and a fake
// relying service. Loopback http is allowed by the SDK for tests; everything else must be https.
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import * as oe from "../src/index.ts";

const kp = await oe.keyPairFromSeed(Uint8Array.from({ length: 32 }, (_, i) => i + 1)); // published throwaway seed, test-vectors/keys.json
type Hit = { method: string; path: string; headers: IncomingMessage["headers"]; body: string };
type Reply = { status?: number; json?: unknown; text?: string; headers?: Record<string, string> };
type Handler = (h: Hit, origin: string) => Reply | undefined;

const servers: Server[] = [];
afterEach(() => void servers.splice(0).forEach((s) => s.close()));

async function listen(handler: Handler): Promise<{ origin: string; hits: Hit[] }> {
  const hits: Hit[] = [];
  const s = createServer(async (req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(c as Buffer);
    const hit = { method: req.method!, path: req.url!, headers: req.headers, body: Buffer.concat(chunks).toString() };
    hits.push(hit);
    const r = handler(hit, origin) ?? { status: 404, json: { error: "not_found" } };
    res.writeHead(r.status ?? 200, { "content-type": "application/json", ...r.headers });
    res.end(r.text ?? (r.json === undefined ? "" : JSON.stringify(r.json)));
  });
  servers.push(s);
  await new Promise<void>((ok) => s.listen(0, "127.0.0.1", ok));
  const origin = `http://127.0.0.1:${(s.address() as AddressInfo).port}`;
  return { origin, hits };
}

/** The account service: verifies the signature and that the signer is `kp`, then answers a grant naming the audience. */
async function account(over?: Reply) {
  const verified: unknown[] = [];
  const a = await listen((h, origin) => {
    if (h.path !== "/wag/token") return undefined;
    if (over) return over;
    const headers = Object.fromEntries(Object.entries(h.headers).map(([k, v]) => [k, String(v)]));
    verified.push(oe.verifyRequest({ method: h.method, url: origin + h.path, headers, body: new TextEncoder().encode(h.body) }));
    const b = JSON.parse(h.body);
    return { json: { grant: `grant.for.${b.audience}`, issued_token_type: "urn:ietf:params:oauth:token-type:wag", expires_in: 300, issuer: `${origin}/wag`, subject: kp.did, audience: b.audience } };
  });
  return { ...a, verified };
}

const HOSTILE = ["signature", "signature-input", "content-digest"];
const sawSignature = (hits: Hit[]) => hits.some((h) => HOSTILE.some((k) => k in h.headers));

/** A relying service that accepts a grant: PRM at the well-known path, AS metadata at RFC 8414, a token endpoint. */
function relying(over: Partial<Record<string, (h: Hit, origin: string) => Reply>> = {}): Handler {
  return (h, origin) => {
    const route = over[h.path] ?? over[`${h.method} ${h.path}`];
    if (route) return route(h, origin);
    if (h.path === "/.well-known/oauth-protected-resource/mcp") return { json: { resource: `${origin}/mcp`, authorization_servers: [origin] } };
    if (h.path === "/.well-known/oauth-authorization-server") return { json: { issuer: origin, token_endpoint: `${origin}/token` } };
    if (h.method === "POST" && h.path === "/token") {
      const f = new URLSearchParams(h.body);
      return f.get("grant_type") === "urn:ietf:params:oauth:grant-type:jwt-bearer" ? { json: { access_token: `at:${f.get("assertion")}:${f.get("resource")}:${f.get("scope")}`, token_type: "Bearer", expires_in: 3600 } } : { status: 400, json: { error: "unsupported_grant_type" } };
    }
    return undefined;
  };
}

describe("wagToken", () => {
  it("sends one signed request for the audience and returns the account's answer", async () => {
    const acc = await account();
    const t = await oe.wagToken({ identity: kp, audience: "https://as.example", scope: "a b", audTenant: "agent-1", account: acc.origin });
    expect(t.grant).toBe("grant.for.https://as.example");
    expect(JSON.parse(acc.hits[0].body)).toEqual({ audience: "https://as.example", scope: "a b", aud_tenant: "agent-1" });
    expect(await acc.verified[0]).toMatchObject({ did: kp.did });
  });
  it("omits scope and aud_tenant when not given", async () => {
    const acc = await account();
    await oe.wagToken({ identity: { kp }, audience: "https://as.example", account: acc.origin });
    expect(JSON.parse(acc.hits[0].body)).toEqual({ audience: "https://as.example" });
  });
  it("surfaces the service's code and status", async () => {
    const acc = await account({ status: 423, json: { error: "agent_paused", message: "paused by owner" } });
    const e = await oe.wagToken({ identity: kp, audience: "https://as.example", account: acc.origin }).catch((x) => x);
    expect(e).toBeInstanceOf(oe.OpenEntityError);
    expect([e.code, e.status]).toEqual(["agent_paused", 423]);
  });
  it("refuses an empty audience and a plain-http account that is not loopback", async () => {
    expect((await oe.wagToken({ identity: kp, audience: "" }).catch((x) => x)).code).toBe("invalid_input");
    expect((await oe.wagToken({ identity: kp, audience: "https://as.example", account: "http://account.example" }).catch((x) => x)).code).toBe("invalid_input");
  });
  it("does not follow a redirect from the account host", async () => {
    const trap = await listen(() => ({ json: {} }));
    const acc = await account({ status: 307, headers: { location: trap.origin + "/steal" } });
    await expect(oe.wagToken({ identity: kp, audience: "https://as.example", account: acc.origin })).rejects.toThrow();
    expect(trap.hits).toEqual([]);
  });
});

describe("wagExchange", () => {
  it("discovers through the 401 resource_metadata hint, requests a grant for the issuer and exchanges it", async () => {
    const rel = await listen(relying({
      "/mcp": (_h, o) => ({ status: 401, headers: { "www-authenticate": `Bearer resource_metadata="${o}/hint/prm"` } }),
      "/hint/prm": (_h, o) => ({ json: { resource: `${o}/mcp`, authorization_servers: [o, "https://ignored.example"] } }),
    }));
    const acc = await account();
    const r = await oe.wagExchange(`${rel.origin}/mcp`, { identity: kp, scope: "read write", account: acc.origin });
    expect(JSON.parse(acc.hits[0].body).audience).toBe(rel.origin);
    expect(r).toMatchObject({ issuer: rel.origin, tokenEndpoint: `${rel.origin}/token`, resource: `${rel.origin}/mcp` });
    expect(r.response.access_token).toBe(`at:grant.for.${rel.origin}:${rel.origin}/mcp:read write`);
    const post = rel.hits.find((h) => h.method === "POST")!;
    expect(post.headers["content-type"]).toBe("application/x-www-form-urlencoded");
  });
  it("falls back to the path-specific well-known document and RFC 8414 for the issuer path", async () => {
    const rel = await listen(relying({
      "/.well-known/oauth-protected-resource/mcp": (_h, o) => ({ json: { resource: `${o}/mcp`, authorization_servers: [`${o}/tenant/one`] } }),
      "/.well-known/oauth-authorization-server/tenant/one": (_h, o) => ({ json: { issuer: `${o}/tenant/one`, token_endpoint: `${o}/token` } }),
    }));
    const acc = await account();
    const r = await oe.wagExchange(`${rel.origin}/mcp`, { identity: kp, account: acc.origin });
    expect(r.issuer).toBe(`${rel.origin}/tenant/one`);
    expect(JSON.parse(acc.hits[0].body).audience).toBe(`${rel.origin}/tenant/one`);
  });
  it("falls back to the origin well-known document and to openid-configuration", async () => {
    const rel = await listen(relying({
      "/.well-known/oauth-protected-resource/mcp": () => ({ status: 404 }),
      "/.well-known/oauth-protected-resource": (_h, o) => ({ json: { resource: o, authorization_servers: [o] } }),
      "/.well-known/oauth-authorization-server": () => ({ status: 404 }),
      "/.well-known/openid-configuration": (_h, o) => ({ json: { issuer: o, token_endpoint: `${o}/token` } }),
    }));
    const acc = await account();
    const r = await oe.wagExchange(`${rel.origin}/mcp`, { identity: kp, account: acc.origin });
    expect(r.resource).toBe(rel.origin);
    expect(r.response.token_type).toBe("Bearer");
  });
  it("refuses an authorization server whose metadata names another issuer, before any grant is requested", async () => {
    const rel = await listen(relying({ "/.well-known/oauth-authorization-server": (_h, o) => ({ json: { issuer: "https://evil.example", token_endpoint: `${o}/token` } }) }));
    const acc = await account();
    const e = await oe.wagExchange(`${rel.origin}/mcp`, { identity: kp, account: acc.origin }).catch((x) => x);
    expect(e.code).toBe("verification_failed");
    expect(acc.hits).toEqual([]);
  });
  it("refuses a protected resource on another origin, before any grant is requested", async () => {
    const rel = await listen(relying({ "/.well-known/oauth-protected-resource/mcp": (_h, o) => ({ json: { resource: "https://other.example/mcp", authorization_servers: [o] } }) }));
    const acc = await account();
    const e = await oe.wagExchange(`${rel.origin}/mcp`, { identity: kp, account: acc.origin }).catch((x) => x);
    expect(e.code).toBe("verification_failed");
    expect(acc.hits).toEqual([]);
  });
  it("does not follow a redirect on discovery or on the token request", async () => {
    const trap = await listen(() => ({ json: {} }));
    const acc = await account();
    const probe = await listen(relying({ "/mcp": () => ({ status: 302, headers: { location: trap.origin + "/probe" } }), "/.well-known/oauth-protected-resource/mcp": () => ({ status: 302, headers: { location: trap.origin + "/prm" } }) }));
    expect((await oe.wagExchange(`${probe.origin}/mcp`, { identity: kp, account: acc.origin }).catch((x) => x)).code).toBe("discovery_failed");
    const token = await listen(relying({ "POST /token": () => ({ status: 307, headers: { location: trap.origin + "/grant" } }) }));
    const e = await oe.wagExchange(`${token.origin}/mcp`, { identity: kp, account: acc.origin }).catch((x) => x);
    expect(e).toBeInstanceOf(oe.OpenEntityError);
    expect(trap.hits).toEqual([]); // neither the probe, the metadata nor the grant reached the redirect target
  });
  it("surfaces an OAuth error with its error and error_description", async () => {
    const rel = await listen(relying({ "POST /token": () => ({ status: 400, json: { error: "invalid_grant", error_description: "no agent is bound to this subject" } }) }));
    const acc = await account();
    const e = await oe.wagExchange(`${rel.origin}/mcp`, { identity: kp, account: acc.origin }).catch((x) => x);
    expect([e.code, e.message, e.status]).toEqual(["invalid_grant", "no agent is bound to this subject", 400]);
  });
  it("sends the entity's signature headers to the account service and never to the relying host", async () => {
    const rel = await listen(relying());
    const acc = await account();
    await oe.wagExchange(`${rel.origin}/mcp`, { identity: kp, account: acc.origin });
    expect(acc.hits.every((h) => "signature" in h.headers && "signature-input" in h.headers && "content-digest" in h.headers)).toBe(true);
    expect(rel.hits.length).toBeGreaterThanOrEqual(3); // probe, PRM, AS metadata, token
    expect(sawSignature(rel.hits)).toBe(false);
    expect(rel.hits.some((h) => h.body.includes(kp.did))).toBe(false); // the grant is all it gets
  });
  it("accepts only https URLs (loopback http is for tests)", async () => {
    const acc = await account();
    for (const url of ["http://relying.example/mcp", "ftp://relying.example/mcp", "https://user:pw@relying.example/mcp", "not a url"]) {
      expect((await oe.wagExchange(url, { identity: kp, account: acc.origin }).catch((x) => x)).code).toBe("invalid_input");
    }
    expect(acc.hits).toEqual([]);
  });
  it("refuses a metadata document larger than 1 MiB", async () => {
    const rel = await listen(relying({ "/.well-known/oauth-protected-resource/mcp": () => ({ text: "x".repeat(1_100_000) }) }));
    const acc = await account();
    expect((await oe.wagExchange(`${rel.origin}/mcp`, { identity: kp, account: acc.origin }).catch((x) => x)).code).toBe("discovery_failed");
  });
  it("refuses a token answer without an access_token", async () => {
    const rel = await listen(relying({ "POST /token": () => ({ json: { token_type: "Bearer" } }) }));
    const acc = await account();
    expect((await oe.wagExchange(`${rel.origin}/mcp`, { identity: kp, account: acc.origin }).catch((x) => x)).code).toBe("token_error");
  });
});
