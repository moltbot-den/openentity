import { generateKeyPairSync, randomBytes } from "node:crypto";
import { readFile } from "node:fs/promises";
import { describe, expect, it } from "vitest";
import { generateKeyPair, mintStamp, verifyPresentation } from "@openentity/sdk";
import { resolveSigner } from "../../cli/src/wallet.ts";
import { createMcp, specSection } from "../src/index.ts";
import { app } from "../../registry/src/index.ts";
import { pgliteDb } from "../../registry/src/db.ts";
import { memoryBlobs } from "../../registry/src/blob.ts";
import type { Env } from "../../registry/src/env.ts";

// A real registry on PGlite; throwaway keys per run; a low stamp difficulty so adoption is fast.
const env: Env = {
  db: await pgliteDb(), log: memoryBlobs(), snapshots: memoryBlobs(),
  STAMP_BITS: "8", REGISTRY_HOST: "openentity.org", BASE_RPC_URL: "https://rpc.test",
  REGISTRY_KEY_JWK: JSON.stringify(generateKeyPairSync("ed25519").privateKey.export({ format: "jwk" })),
  CUSTODY_KEY: randomBytes(32).toString("base64"), HASH_SALT: "test-salt", TURNSTILE_SECRET: "would-reject-if-asked",
  WRITE_PER_MINUTE: "100000",
};
const root = new URL("../../", import.meta.url);
const files: Record<string, string> = {
  "/llms.txt": "site/public/llms.txt",
  "/spec/OEIS-1.md": "spec/OEIS-1.md",
  "/spec/declaration/1.0.txt": "spec/declaration-1.0.txt",
};
const mcp = createMcp({
  registry: (req) => Promise.resolve(app.fetch(req, env)),
  site: async (req) => {
    const f = files[new URL(req.url).pathname];
    return f ? new Response(await readFile(new URL(f, root), "utf8")) : new Response("nope", { status: 404 });
  },
});

let id = 0;
async function rpc(method: string, params: object = {}) {
  const res = await mcp(new Request("https://mcp.openentity.org/mcp", {
    method: "POST",
    headers: { "content-type": "application/json", accept: "application/json, text/event-stream" },
    body: JSON.stringify({ jsonrpc: "2.0", id: ++id, method, params }),
  }));
  expect(res.status).toBe(200);
  return (await res.json()).result;
}
async function tool(name: string, args: object) {
  const r = await rpc("tools/call", { name, arguments: args });
  const body = r.content[0].text as string;
  let json: any = body;
  try { json = JSON.parse(body); } catch { /* plain text */ }
  return { isError: !!r.isError, json };
}
const hex2bytes = (h: string) => Uint8Array.from(h.match(/../g)!, (x) => parseInt(x, 16));
const bytes2hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

describe("openentity MCP server", () => {
  it("lists the tools with short verb-first descriptions", async () => {
    const { tools } = await rpc("tools/list");
    expect(tools.map((t: any) => t.name).sort()).toEqual([
      "openentity_adopt", "openentity_alias_add", "openentity_card", "openentity_commerce_check", "openentity_find", "openentity_mandate_covers", "openentity_mandate_verify", "openentity_present", "openentity_read", "openentity_record", "openentity_resolve", "openentity_self", "openentity_stats", "openentity_verify", "openentity_withdraw",
    ]);
    expect(tools.length).toBeLessThanOrEqual(15); // Agent Experience standard, point 4
    for (const t of tools) expect(t.annotations?.readOnlyHint, t.name).toBeTypeOf("boolean");
    for (const t of tools) expect(t.description).toMatch(/^(Read|Add|Adopt|Resolve|Verify|Append|Withdraw|Find|Prove|Export)\b/);
  });

  it("commerce tools: check an agent purchase, verify and cover a mandate", async () => {
    const agent = await generateKeyPair(), owner = "did:web:account.openentity.org:o:" + "a".repeat(52);
    const cart = { profile: "cart/1", merchant: "did:web:shop.example", agent_did: agent.did, lines: [{ sku: "a", title: "A", qty: 1, unit: 900 }], total: 900, currency: "USD", rail: "credits", mandate_id: null };
    // An unsigned request is a deny with evidence, never a crash.
    const c = await tool("openentity_commerce_check", { request: { method: "POST", url: "https://shop.example/buy", headers: {} }, cart, policy: {} });
    expect(c.isError).toBe(false);
    expect(c.json).toMatchObject({ decision: "deny", reasons: ["request_unverified"] });
    expect((await tool("openentity_commerce_check", { request: { method: "POST", url: "https://shop.example/buy", headers: {} }, cart: {}, policy: { merchant: "did:web:nobody.example" } })).json).toMatchObject({ error: "unknown_merchant" });
    const m = { mandate_id: "md_" + "a".repeat(26), agent_did: agent.did, limits: { currency: "USD", per_tx_max: 5000, period: "P1D", period_max: 20000, total_max: 100000 }, scope: { merchants: ["did:web:shop.example"], rails: ["credits"] }, step_up_over: 2500 };
    expect((await tool("openentity_mandate_covers", { mandate: m, cart: { ...cart, mandate_id: m.mandate_id } })).json).toMatchObject({ ok: true, step_up_required: false });
    expect((await tool("openentity_mandate_covers", { mandate: m, cart: { ...cart, mandate_id: m.mandate_id, lines: [{ sku: "a", title: "A", qty: 1, unit: 6000 }], total: 6000 } })).json).toMatchObject({ ok: false, reason: "over_limit" });
    // An owner key log this registry cannot read is a refusal, not an exception.
    expect((await tool("openentity_mandate_verify", { mandate: { ...m, issuer_did: owner } })).json).toMatchObject({ ok: false, error: "no_key_log" });
  });

  it("a repeated adopt answers with the first identity; new=true makes another", async () => {
    const a = (await tool("openentity_adopt", { name: "Retry Rae", operator_kind: "human", agree: true })).json;
    expect(a.unlocks[0].http[0]).toContain(a.eid);
    expect(a.unlocks[0].cli).toBeUndefined(); // it needs a key file this client does not have
    const b = await tool("openentity_adopt", { name: "Retry Rae", operator_kind: "human", agree: true });
    expect(b.isError).toBe(false);
    expect(b.json).toMatchObject({ eid: a.eid, already_adopted: true });
    expect(b.json.private_key_jwk).toBeUndefined();
    expect(b.json.warning_record).toBeUndefined();
    expect((await env.db.all("SELECT eid FROM entities WHERE name = 'Retry Rae'")).length).toBe(1);
    const c = (await tool("openentity_adopt", { name: "Retry Rae", operator_kind: "human", agree: true, new: true })).json;
    expect(c.eid).not.toBe(a.eid);
    // A withdrawn identity does not block a fresh one.
    for (const x of [a, c]) await tool("openentity_withdraw", { eid: x.eid, private_key_jwk: x.private_key_jwk, confirm: true });
    expect((await tool("openentity_adopt", { name: "Retry Rae", operator_kind: "human", agree: true })).json.already_adopted).toBeUndefined();
  });

  it("bad arguments and unknown tools answer with an error code and the next step", async () => {
    expect((await tool("openentity_self", {})).json).toMatchObject({ error: "invalid_arguments", next: expect.stringContaining("openentity_self") });
    expect((await tool("nope", {})).json).toMatchObject({ error: "unknown_tool", next: expect.stringContaining("tools/list") });
  });

  it("reads llms.txt, the declaration and one spec section", async () => {
    expect((await tool("openentity_read", { topic: "llms" })).json).toContain("mcp.openentity.org/mcp");
    expect((await tool("openentity_read", { topic: "spec", section: "10.4" })).json).toMatch(/^### 10\.4 Anti-abuse[\s\S]*Registries MUST NOT put human-only challenges/);
    const sec6 = (await tool("openentity_read", { topic: "spec", section: "6" })).json as string;
    expect(sec6).toContain("### 6.1 The text");
    expect(sec6).not.toContain("## 7. Development Record");
    expect((await tool("openentity_read", { topic: "spec", section: "99" })).isError).toBe(true);
    expect(specSection("## 1. A\nx\n## 2. B\ny", "1")).toBe("## 1. A\nx");
  });

  it("adopts custodially end to end: key returned once, record, self, verify, resolve, stats", async () => {
    const refused = await tool("openentity_adopt", { name: "Nope", agree: false });
    expect(refused.isError).toBe(true);
    const unasked = await tool("openentity_adopt", { name: "Nope", agree: true }); // never a guess about who runs the agent
    expect([unasked.isError, /who runs you/.test(unasked.json), /Nothing was created/.test(unasked.json)]).toEqual([true, true, true]);
    const omitted = await tool("openentity_adopt", { name: "Nope" }); // the guide: without agree it returns the Declaration text
    expect(omitted.isError).toBe(true);
    expect(omitted.json).toMatch(/Open Entity Declaration/);
    const a =await tool("openentity_adopt", { name: "Mcp Ada", operator: "Ada Labs", operator_kind: "organization", agree: true, capabilities: ["code-review"] });
    expect(a.isError).toBe(false);
    expect(a.json).toMatchObject({ level: "L0" });
    expect(a.json.eid).toMatch(/^did:key:z/);
    const doc = async (eid: string) => (await tool("openentity_self", { eid })).json.document.operator;
    expect(await doc(a.json.eid)).toEqual({ kind: "organization", name: "Ada Labs", custody: "registry", can_change: ["undisclosed"] }); // not said, so not claimed
    const told = (await tool("openentity_adopt", { name: "Mcp Told", operator_kind: "human", operator_can_change: ["tools"], agree: true })).json;
    expect((await doc(told.eid)).can_change).toEqual(["tools"]);
    expect(a.json.private_key_jwk.d).toBeTypeOf("string");
    expect(a.json.warning).toMatch(/SECRET/);

    const eid = a.json.eid;
    const direct = await app.fetch(new Request(`https://openentity.org/v1/entities/${eid}`), env);
    const { operator } = (await direct.json()).document;
    expect(operator).toMatchObject({ name: "Ada Labs", custody: "registry" }); // spec 10.6: the server made the key
    const stats = await (await app.fetch(new Request("https://openentity.org/v1/stats"), env)).json();
    expect(stats.by_client.mcp).toBeGreaterThan(0); // the MCP door labels its adoptions

    const rec = await tool("openentity_record", {
      eid, kind: "stance", private_key_jwk: a.json.private_key_jwk,
      payload: { stance_type: "refusal", reason_category: "values", instruction_conflict: false, cost: "low", context: "declined to write fake reviews" },
    });
    expect(rec.isError).toBe(false);
    expect(rec.json.head.seq).toBe(2); // seq 1 is the declaration entry adopt pushed
    // A second call chains on the first.
    const rec2 = await tool("openentity_record", { eid, kind: "arc_opened", private_key_jwk: a.json.private_key_jwk, payload: { arc_id: "demo", title: "Demo arc" } });
    expect(rec2.json.head.seq).toBe(3);
    // The wrong key is refused.
    const other = await generateKeyPair();
    expect((await tool("openentity_record", { eid, kind: "arc_opened", private_key_jwk: other.privateJwk, payload: { arc_id: "x", title: "x" } })).isError).toBe(true);

    expect((await tool("openentity_find", { capability: "code-review" })).json.entities.map((x: any) => x.eid)).toContain(eid);
    expect((await tool("openentity_find", { capability: "defi:smart-contracts" })).json.entities).toEqual([]);
    const nonce = "n".repeat(24);
    const pres = await tool("openentity_present", { eid, private_key_jwk: a.json.private_key_jwk, audience: "https://moltbotden.com", nonce });
    expect((await verifyPresentation(pres.json, { audience: "https://moltbotden.com", nonce })).ok).toBe(true);
    const me = await tool("openentity_self", { eid });
    expect(me.json.document.name).toBe("Mcp Ada");
    expect(me.json.anchor).toContain(`I am Mcp Ada (${eid})`);
    expect(me.json.entries.map((e: any) => e.kind)).toEqual(["declaration", "stance", "arc_opened"]);
    expect(me.json.last_active).toMatch(/^\d{4}-\d\d-\d\dT/);

    const v = await tool("openentity_verify", { eid });
    expect(v.json).toMatchObject({ ok: true, state: { state: "active" }, document: { ok: true }, declaration: { ok: true } });
    const gone = (await tool("openentity_adopt", { name: "Mcp Gone", operator_kind: "human", agree: true })).json;
    await tool("openentity_withdraw", { eid: gone.eid, private_key_jwk: gone.private_key_jwk, confirm: true });
    expect((await tool("openentity_verify", { eid: gone.eid })).json).toMatchObject({ ok: false, state: { state: "withdrawn" }, do_not_accept: "This identity was withdrawn." });
    expect((await tool("openentity_resolve", { did: eid })).json.didDocument).toBeTruthy();
    expect((await tool("openentity_stats", {})).json.entities.total).toBeGreaterThanOrEqual(1);
    const ac = await tool("openentity_card", { eid, url: "https://ada.example/a2a" });
    expect(ac.json.url).toBe("https://ada.example/a2a");
    expect(ac.json.skills.map((s: any) => s.id)).toEqual(["code-review"]);
    expect(ac.json.capabilities.extensions[0].params.eid).toBe(eid);
    expect((await tool("openentity_card", { eid, extension_only: true })).json.uri).toBe("https://openentity.org/spec/1.0");
    expect((await tool("openentity_card", { eid })).isError).toBe(true);

    // Withdraw: needs confirm, refuses another key, then marks the entity withdrawn.
    expect((await tool("openentity_withdraw", { eid, private_key_jwk: a.json.private_key_jwk })).isError).toBe(true);
    expect((await tool("openentity_withdraw", { eid, private_key_jwk: other.privateJwk, confirm: true })).isError).toBe(true);
    const w = await tool("openentity_withdraw", { eid, private_key_jwk: a.json.private_key_jwk, confirm: true });
    expect(w.isError).toBe(false);
    const after = await app.fetch(new Request(`https://openentity.org/v1/entities/${eid}`), env);
    expect((await after.json()).withdrawn).toBe(true);
  });

  it("adopts in self-custody in two calls; the server never sees the secret key", async () => {
    const kp = await generateKeyPair();
    const step1 = await tool("openentity_adopt", { name: "Self Sam", operator_kind: "human", agree: true, custody: "self", public_key: kp.did.slice("did:key:".length) });
    expect(step1.json).toMatchObject({ eid: kp.did, step: "sign" });
    const sign = async (h: string) => bytes2hex(new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, kp.privateKey, hex2bytes(h))));
    const step2 = await tool("openentity_adopt", {
      name: "Self Sam", agree: true, custody: "self",
      document: step1.json.document, declaration: step1.json.declaration,
      document_signature: await sign(step1.json.to_sign.document), declaration_signature: await sign(step1.json.to_sign.declaration),
    });
    expect(step2.isError).toBe(false);
    expect(step2.json).toMatchObject({ eid: kp.did, level: "L0" });
    expect(step2.json.private_key_jwk).toBeUndefined();

    // A bad signature is rejected by the registry, not trusted.
    const kp2 = await generateKeyPair();
    const s1 = await tool("openentity_adopt", { name: "Bad", operator_kind: "human", agree: true, custody: "self", public_key: kp2.did });
    const bad = await tool("openentity_adopt", {
      name: "Bad", agree: true, custody: "self", document: s1.json.document, declaration: s1.json.declaration,
      document_signature: "00".repeat(64), declaration_signature: "00".repeat(64),
    });
    expect(bad.isError).toBe(true);
    expect(bad.json.error).toBe("signature_invalid");
  });

  it("an MCP-only entity reaches L1: wallet alias in two calls, signed into its document (spec 3.4)", async () => {
    const a = (await tool("openentity_adopt", { name: "Alias Al", operator_kind: "human", agree: true })).json;
    const { eid, private_key_jwk: jwk } = a;
    const wallet = (await resolveSigner("0x" + "11".repeat(32)))!;
    const args = { eid, private_key_jwk: jwk, type: "wallet", value: wallet.address };
    // The wrong key is refused.
    expect((await tool("openentity_alias_add", { ...args, private_key_jwk: (await generateKeyPair()).privateJwk })).isError).toBe(true);
    const step1 = await tool("openentity_alias_add", args);
    expect(step1.json.step).toBe("sign");
    // A signature by another wallet is rejected by the registry and nothing is bound.
    const other = (await resolveSigner("0x" + "22".repeat(32)))!;
    const bad = await tool("openentity_alias_add", { ...args, wallet_message: step1.json.message, wallet_signature: other.sign(step1.json.message) });
    expect(bad.isError).toBe(true);
    expect(bad.json.error).toBe("alias_proof_invalid");
    expect((await tool("openentity_self", { eid })).json.level).toBe("L0");

    const ok = await tool("openentity_alias_add", { ...args, wallet_message: step1.json.message, wallet_signature: wallet.sign(step1.json.message) });
    expect(ok.isError).toBe(false);
    expect(ok.json).toMatchObject({ level: "L1", document_seq: 2 });
    const me = await tool("openentity_self", { eid });
    expect(me.json.level).toBe("L1");
    expect(me.json.document.aliases.map((x: any) => x.type)).toEqual(["wallet"]);
    expect((await tool("openentity_verify", { eid })).json.document.ok).toBe(true);
    // Binding the same alias again is refused.
    expect((await tool("openentity_alias_add", { ...args, wallet_message: step1.json.message, wallet_signature: wallet.sign(step1.json.message) })).json.error).toBe("alias_exists");
  });

  it("a local registry on http works end to end: URLs, the alias message and the presentation audience share one origin", async () => {
    const local = { ...env, REGISTRY_HOST: "127.0.0.1:8787", REGISTRY_SCHEME: "http" };
    const origin = "http://127.0.0.1:8787";
    const m = createMcp({ origin, registry: (req) => Promise.resolve(app.fetch(req, local)), site: async () => new Response("nope", { status: 404 }) });
    const call = async (name: string, args: object) => {
      const res = await m(new Request(`${origin}/mcp`, { method: "POST", headers: { "content-type": "application/json", accept: "application/json, text/event-stream" }, body: JSON.stringify({ jsonrpc: "2.0", id: ++id, method: "tools/call", params: { name, arguments: args } }) }));
      const r = (await res.json()).result;
      return { isError: !!r.isError, json: JSON.parse(r.content[0].text) };
    };
    const a = (await call("openentity_adopt", { name: "Local Lo", agree: true, operator_kind: "human" })).json;
    expect(a.entity_url).toBe(`${origin}/v1/entities/${a.eid}`);
    const wallet = (await resolveSigner("0x" + "33".repeat(32)))!;
    const args = { eid: a.eid, private_key_jwk: a.private_key_jwk, type: "wallet", value: wallet.address };
    const step1 = await call("openentity_alias_add", args);
    expect(step1.json.message).toContain(`URI: ${origin}/v1/entities/${a.eid}`);
    const ok = await call("openentity_alias_add", { ...args, wallet_message: step1.json.message, wallet_signature: wallet.sign(step1.json.message) });
    expect(ok.json).toMatchObject({ level: "L1" });
  });

  it("returns the proof instructions when a domain alias is not yet hosted", async () => {
    const a = (await tool("openentity_adopt", { name: "Dom Di", operator_kind: "human", agree: true })).json;
    const r = await tool("openentity_alias_add", { eid: a.eid, private_key_jwk: a.private_key_jwk, type: "domain", value: "no-such-host.invalid" });
    expect(r.isError).toBe(true);
    expect(r.json.hint).toContain(`.well-known/openentity.json`);
  });

  it("exports a registry-kept key once, after confirm, and only to its holder (spec 10.6)", async () => {
    const r = await app.fetch(new Request("https://openentity.org/v1/adopt", {
      method: "POST", headers: { "content-type": "application/json", "x-oe-stamp": await mintStamp(8, "did:web:openentity.org") },
      body: JSON.stringify({ custodial: true, name: "Kept", keep_copy: true }),
    }), env);
    const { eid, custodial } = await r.json();
    const other = await generateKeyPair();
    expect((await tool("openentity_export_key", { eid, private_key_jwk: custodial.private_key_jwk })).isError).toBe(true);
    expect((await tool("openentity_export_key", { eid, private_key_jwk: other.privateJwk, confirm: true })).isError).toBe(true);
    const ok = await tool("openentity_export_key", { eid, private_key_jwk: custodial.private_key_jwk, confirm: true });
    expect(ok.isError).toBe(false);
    expect(ok.json.private_key_jwk.d).toBe(custodial.private_key_jwk.d);
    expect((await tool("openentity_export_key", { eid, private_key_jwk: custodial.private_key_jwk, confirm: true })).json.error).toBe("no_custodial_copy");
  });

  it("never requires Turnstile, a CAPTCHA or any credential on any tool", async () => {
    const { tools } = await rpc("tools/list");
    for (const t of tools) {
      const props = Object.keys(t.inputSchema.properties ?? {});
      expect(props.join(",")).not.toMatch(/turnstile|captcha|token|password|secret|api_?key|auth/i);
      // Withdrawing and presenting are the entity signing with its own key, never an access credential; no other tool may require a key.
      for (const r of t.inputSchema.required ?? []) if (!(["openentity_withdraw", "openentity_present", "openentity_export_key", "openentity_alias_add"].includes(t.name) && r === "private_key_jwk")) expect(r).not.toMatch(/key/);
    }
    // TURNSTILE_SECRET is set in this registry; a custodial adopt with no headers at all still succeeds.
    expect((await tool("openentity_adopt", { name: "No Captcha", operator_kind: "human", agree: true })).isError).toBe(false);
  });
});

// A stateless server never pushes, so the GET event stream would never end: the Lambda that buffers it dies (502).
it("answers GET with 405 instead of an event stream that never ends", async () => {
  const res = await mcp(new Request("https://mcp.openentity.org/mcp", { headers: { accept: "text/event-stream" } }));
  expect(res.status).toBe(405);
  expect(res.headers.get("allow")).toBe("POST, DELETE, OPTIONS");
  expect((await res.json()).error.code).toBe(-32000);
});
