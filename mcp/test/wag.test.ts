// wag_exchange through the local MCP server against a fake OpenEntity Account and a fake relying service (loopback http, which the SDK allows for tests).
import { createServer, type Server } from "node:http";
import { mkdtemp, rm } from "node:fs/promises";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { buildDocument, generateKeyPair, signObject, verifyRequest, type KeyPair } from "@openentity/sdk";
import { createEntityDir, setCurrent } from "../../cli/src/store.ts";
import { localServer } from "../src/local.ts";

const servers: Server[] = [];
async function listen(h: (req: { method: string; url: string; headers: Record<string, any>; body: string }, origin: string) => { status?: number; json?: unknown } | undefined | Promise<{ status?: number; json?: unknown } | undefined>) {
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

let home: string, kp: KeyPair, client: Client, relying: string;
const signed: string[] = [];
beforeAll(async () => {
  home = await mkdtemp(join(tmpdir(), "oe-mcp-wag-"));
  process.env.OPENENTITY_HOME = home;
  kp = await generateKeyPair();
  await createEntityDir(kp, { doc: await signObject(buildDocument({ kp, name: "MCP Wag", description: "d" }), kp), state: { registry: "https://openentity.org", docSeq: 1, recordPushed: 0 } });
  await setCurrent(kp.did);
  const account = await listen(async (req, o) => {
    const { did } = await verifyRequest({ method: req.method, url: o + req.url, headers: req.headers as Record<string, string>, body: new TextEncoder().encode(req.body) });
    signed.push(did);
    return { json: { grant: `grant.for.${JSON.parse(req.body).audience}`, expires_in: 300, subject: did } };
  });
  relying = await listen((req, o) => {
    if ("signature" in req.headers) signed.push("LEAK");
    if (req.url === "/.well-known/oauth-protected-resource/mcp") return { json: { resource: `${o}/mcp`, authorization_servers: [o] } };
    if (req.url === "/.well-known/oauth-authorization-server") return { json: { issuer: o, token_endpoint: `${o}/token` } };
    if (req.method === "POST" && req.url === "/token") return { json: { access_token: "at-1", token_type: "Bearer", expires_in: 3600 } };
    return undefined;
  });
  const [a, b] = InMemoryTransport.createLinkedPair();
  await localServer({ account }).connect(a);
  client = new Client({ name: "claude-code", version: "9" });
  await client.connect(b);
});
afterAll(async () => {
  servers.forEach((s) => s.close());
  await client.close();
  await rm(home, { recursive: true, force: true });
});

describe("wag_exchange", () => {
  it("signs in to a service with the paired key and gives the relying service nothing but the grant", async () => {
    const r: any = await client.callTool({ name: "wag_exchange", arguments: { url: `${relying}/mcp`, scope: "read" } });
    expect(r.isError).toBeFalsy();
    expect(JSON.parse(r.content[0].text)).toMatchObject({ issuer: relying, tokenEndpoint: `${relying}/token`, resource: `${relying}/mcp`, response: { access_token: "at-1" } });
    expect(signed).toEqual([kp.did]);
  });
  it("reports a refusal as a tool error with the code", async () => {
    const r: any = await client.callTool({ name: "wag_exchange", arguments: { url: "http://relying.example/mcp" } });
    expect([r.isError, r.content[0].text]).toEqual([true, expect.stringMatching(/^invalid_input: /)]);
  });
});
