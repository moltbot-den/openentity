// `openentity wag token` and `openentity wag exchange` against the fake registry, a fake account service that checks the
// signature, and a fake relying service (loopback http, which the SDK allows for tests).
import { createServer, type Server } from "node:http";
import { mkdtemp, rm } from "node:fs/promises";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { verifyRequest } from "@openentity/sdk";
import { run } from "../src/main";
import { startFake, type Fake } from "./fake-registry";

let fake: Fake, home: string, eid: string;
const servers: Server[] = [];
const seen: { account: { path: string; body: any }[]; relying: string[] } = { account: [], relying: [] };
let accountReply: { status: number; json: unknown } | undefined;
let issuerOverride: string | undefined;

async function listen(h: (req: { method: string; url: string; headers: Record<string, any>; body: string }, origin: string) => { status?: number; json?: unknown } | undefined | Promise<{ status?: number; json?: unknown } | undefined>): Promise<string> {
  const s = createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(c as Buffer);
    const r = await h({ method: req.method!, url: req.url!, headers: req.headers, body: Buffer.concat(chunks).toString() }, origin) ?? { status: 404, json: {} };
    res.writeHead(r.status ?? 200, { "content-type": "application/json" });
    res.end(JSON.stringify(r.json ?? {}));
  });
  servers.push(s);
  await new Promise<void>((ok) => s.listen(0, "127.0.0.1", ok));
  const origin = `http://127.0.0.1:${(s.address() as AddressInfo).port}`;
  return origin;
}

let account: string, relying: string;
beforeAll(async () => {
  fake = await startFake();
  account = await listen(async (req, o) => {
    if (req.url !== "/wag/token") return undefined;
    if (accountReply) return accountReply;
    const body = JSON.parse(req.body);
    await verifyRequest({ method: req.method, url: o + req.url, headers: req.headers as Record<string, string>, body: new TextEncoder().encode(req.body) });
    seen.account.push({ path: req.url, body });
    return { json: { grant: `grant.for.${body.audience}`, issued_token_type: "urn:ietf:params:oauth:token-type:wag", expires_in: 300, issuer: `${o}/wag`, subject: eid, audience: body.audience } };
  });
  relying = await listen((req, o) => {
    seen.relying.push(`${req.method} ${req.url}`);
    if (req.url === "/.well-known/oauth-protected-resource/mcp") return { json: { resource: `${o}/mcp`, authorization_servers: [o] } };
    if (req.url === "/.well-known/oauth-authorization-server") return { json: { issuer: issuerOverride ?? o, token_endpoint: `${o}/token` } };
    if (req.method === "POST" && req.url === "/token") return { json: { access_token: `at:${new URLSearchParams(req.body).get("assertion")}`, token_type: "Bearer", expires_in: 3600 } };
    return undefined;
  });
});
afterAll(async () => {
  servers.forEach((s) => s.close());
  await fake.close();
});
beforeEach(async () => {
  home = await mkdtemp(join(tmpdir(), "oe-wag-"));
  process.env.OPENENTITY_HOME = home;
  accountReply = issuerOverride = undefined;
  seen.account = [];
  seen.relying = [];
  await cli("adopt", "--name", "Wag Tester", "--agree", "--registry", fake.url);
  eid = JSON.parse((await cli("whoami", "--json", "--registry", fake.url)).out).eid;
});
afterEach(() => rm(home, { recursive: true, force: true }));

async function cli(...args: string[]) {
  let out = "", err = "";
  const code = await run(args, { out: (s) => void (out += s), err: (s) => void (err += s) });
  return { code, out, err };
}

describe("wag token", () => {
  it("prints the grant; --json prints the account's whole answer", async () => {
    const r = await cli("wag", "token", "--aud", "https://as.example", "--scope", "a b", "--tenant", "agent-1", "--account", account);
    expect([r.code, r.out]).toEqual([0, "grant.for.https://as.example\n"]);
    expect(seen.account[0].body).toEqual({ audience: "https://as.example", scope: "a b", aud_tenant: "agent-1" });
    const j = await cli("wag", "token", "--aud", "https://as.example", "--account", account, "--json");
    expect(JSON.parse(j.out)).toMatchObject({ grant: "grant.for.https://as.example", expires_in: 300, subject: eid });
  });
  it("needs --aud (exit 1) and reports the service's refusal (exit 4)", async () => {
    expect((await cli("wag", "token", "--account", account)).code).toBe(1);
    expect((await cli("wag")).code).toBe(1);
    accountReply = { status: 423, json: { error: "agent_paused", message: "paused" } };
    const r = await cli("wag", "token", "--aud", "https://as.example", "--account", account);
    expect(r.code).toBe(4);
    expect(r.err).toContain("agent_paused");
  });
});

describe("wag exchange", () => {
  it("prints the access token; --json prints the discovered issuer, token endpoint, resource and the answer", async () => {
    const r = await cli("wag", "exchange", `${relying}/mcp`, "--account", account);
    expect(r.code, r.err).toBe(0);
    expect(r.out).toBe(`at:grant.for.${relying}\n`);
    expect(seen.account[0].body).toEqual({ audience: relying });
    const j = JSON.parse((await cli("wag", "exchange", `${relying}/mcp`, "--account", account, "--json")).out);
    expect(j).toMatchObject({ issuer: relying, token_endpoint: `${relying}/token`, resource: `${relying}/mcp`, response: { token_type: "Bearer", expires_in: 3600 } });
  });
  it("exit 3 when the service's metadata names another issuer; exit 2 when it cannot be reached; exit 1 without a url", async () => {
    issuerOverride = "https://evil.example";
    expect((await cli("wag", "exchange", `${relying}/mcp`, "--account", account)).code).toBe(3);
    expect(seen.account).toEqual([]);
    expect((await cli("wag", "exchange", "http://127.0.0.1:1/mcp", "--account", account)).code).toBe(2);
    expect((await cli("wag", "exchange", "--account", account)).code).toBe(1);
  });
});
