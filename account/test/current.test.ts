// A key whose identity was withdrawn or recovered gets no grant, no product keys and no pairing. The registry here is the real one
// (registry/src, its own PGlite), driven by the SDK, so a change in what it answers about lineage fails this file.
import { adopt, buildPresentation, generateKeyPair, rotate, signRequest, withdraw, type KeyPair } from "@openentity/sdk";
import { afterAll, beforeEach, expect, test, vi } from "vitest";
import { generateKeyPairSync } from "node:crypto";
import { createApp } from "../src/app.ts";
import { FRESH, RECHECK } from "../src/current.ts";
import { runJobs } from "../src/jobs.ts";
import { app as registry } from "../../registry/src/index.ts";
import { pgliteDb } from "../../registry/src/db.ts";
import { memoryBlobs } from "../../registry/src/blob.ts";
import { ORIGIN, SERVICE_DID, caller, testDeps } from "./helpers.ts";

const env: any = {
  db: await pgliteDb(), log: memoryBlobs(), snapshots: memoryBlobs(), STAMP_BITS: "1", REGISTRY_HOST: "openentity.org", BASE_RPC_URL: "https://rpc.test",
  REGISTRY_KEY_JWK: JSON.stringify(generateKeyPairSync("ed25519").privateKey.export({ format: "jwk" })), HASH_SALT: "s", WRITE_PER_MINUTE: "100000",
};
const real = (async (u: RequestInfo | URL, init?: RequestInit) => registry.fetch(new Request(String(u), init), env)) as typeof fetch;
vi.stubGlobal("fetch", real); // the SDK's calls
const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
afterAll(() => { vi.unstubAllGlobals(); warn.mockRestore(); });

const d = await testDeps(), call = caller(createApp(d));
let reads = 0;
const registryIs = (f: typeof fetch) => { d.fetch = ((u, i) => { reads++; return f(u, i); }) as typeof fetch; };
beforeEach(() => { vi.useRealTimers(); registryIs(real); reads = 0; warn.mockClear(); });

const signed = async (kp: KeyPair, method: string, path: string, body?: unknown) => {
  const raw = body === undefined ? undefined : JSON.stringify(body);
  return call(method, path, raw, await signRequest({ method, url: `${ORIGIN}${path}`, body: raw ? new TextEncoder().encode(raw) : undefined, privateKey: kp, did: kp.did }));
};
const grant = (kp: KeyPair) => signed(kp, "POST", "/wag/token", { audience: "https://rs.example.test" });
const renew = (kp: KeyPair) => signed(kp, "POST", "/v1/agent/credentials/renew");
const claim = async (kp: KeyPair) => signed(kp, "POST", "/v1/pair", { code: "OE-AAAA-BBBB", presentation: await buildPresentation(kp, { audience: SERVICE_DID, nonce: "pair:OE-AAAA-BBBB" }), framework: "x", sdk: "x", sdk_version: "1" });
/** An adopted identity that is also paired, as the agent whose keys could be renewed. */
async function agent(name = "A") {
  const kp = await generateKeyPair();
  await adopt(kp, { name });
  await d.db.run("INSERT INTO accounts (id, app_account_token, created_at) VALUES ('acct_c', gen_random_uuid()::text, 1) ON CONFLICT DO NOTHING");
  await d.db.run("INSERT INTO agents (did, account_id, owner_did, permissions, perm_seq, state, pause_seq, link_epoch, paired_at) VALUES ($1, 'acct_c', 'did:web:owner', '[]', 1, 'active', 0, 1, 1)", [kp.did]);
  return kp;
}
await d.db.run("INSERT INTO accounts (id, app_account_token, created_at) VALUES ('acct_p', gen_random_uuid()::text, 1)");
await d.db.run("INSERT INTO pairings (id, account_id, code, state, created_at, expires_at) VALUES ('pr_x', 'acct_p', 'OE-AAAA-BBBB', 'waiting', 1, 99999999999)");

test("withdrawn: no grant, no renewed keys, no pairing, and the answer is remembered for good", async () => {
  const kp = await agent();
  expect((await grant(kp)).status).toBe(200);
  expect((await renew(kp)).status).toBe(200);
  await withdraw(kp);
  for (const act of [grant, renew, claim]) expect(await act(kp)).toMatchObject({ status: 403, body: { error: "withdrawn" } });
  const asked = reads;
  registryIs((async () => Response.json({ withdrawn: false, lineage: { successor: null } })) as typeof fetch); // not even a registry that says otherwise
  expect((await grant(kp)).status).toBe(403);
  expect(asked).toBe(3); // two active reads and the one that found the withdrawal
});

test("a rotated key still works, and withdrawing with the new key stops the old one too, however many rotations ago", async () => {
  const a = await agent();
  const b = (await rotate({ previous: a })).successor, c = (await rotate({ previous: b })).successor;
  for (const kp of [a, b, c]) expect((await grant(kp)).status).toBe(200);
  await withdraw(c);
  for (const kp of [a, b, c]) expect(await grant(kp), "after the newest key withdrew").toMatchObject({ status: 403, body: { error: "withdrawn" } });
  expect((await renew(a)).body.error).toBe("withdrawn");
});

test("recovered: the old key gets nothing, also when it was rotated first; the new key does", async () => {
  const a = await agent(), b = (await rotate({ previous: a })).successor, c = (await rotate({ previous: b })).successor;
  // A real recovery needs a proven domain or wallet; only the basis the registry reports matters here.
  await env.db.run("UPDATE continuity_links SET basis = 'recovery' WHERE previous = $1", [b.did]);
  for (const kp of [a, b]) expect(await grant(kp)).toMatchObject({ status: 403, body: { error: "recovered" } });
  expect(await renew(a)).toMatchObject({ status: 403, body: { error: "recovered" } });
  expect((await grant(c)).status).toBe(200);
});

test("guard: a failed read never opens the door, except for an identity seen active minutes ago", async () => {
  const kp = await agent();
  const broken: [string, () => Response | Promise<Response>][] = [
    ["429", () => new Response("{}", { status: 429 })], ["503", () => new Response("down", { status: 503 })], ["html", () => new Response("<html>")], ["empty", () => Response.json({})],
    ["no lineage", () => Response.json({ withdrawn: false })], ["unreachable", () => Promise.reject(new Error("no route"))], ["404 page", () => new Response("x", { status: 502 })],
    ["endless rotations", () => Response.json({ withdrawn: false, lineage: { successor: kp.did, successor_link: { basis: "rotation" } } })],
  ];
  for (const [what, answer] of broken) {
    registryIs((async () => answer()) as typeof fetch);
    for (const act of [grant, claim]) {
      const r = await act(kp);
      expect(r, what).toMatchObject({ status: 503, body: { error: "registry_unreachable" } });
      expect(r.headers.get("retry-after"), what).toBe("30");
    }
  }
  expect(warn.mock.calls.flat().join()).not.toContain(kp.did); // the log names no identity
  registryIs(real);
  expect((await grant(kp)).status).toBe(200);
  registryIs((async () => new Response("", { status: 429 })) as typeof fetch);
  expect((await grant(kp)).status).toBe(200);
  await d.db.run("UPDATE identity_state SET checked_at = checked_at - $2 WHERE did = $1", [kp.did, FRESH]);
  expect((await grant(kp)).status).toBe(503);
});

test("renewals refused while the registry is down do not use up the day's quota; the reads have a limit of their own", async () => {
  const kp = await agent();
  registryIs((async () => new Response("", { status: 503 })) as typeof fetch);
  for (let i = 0; i < 8; i++) expect((await renew(kp)).status).toBe(503);
  registryIs(real);
  for (let i = 0; i < 6; i++) expect((await renew(kp)).status).toBe(200);
  expect((await renew(kp)).status).toBe(429); // the day's six are still six
  reads = 0;
  for (let i = 0; i < 40; i++) await renew(kp);
  expect(reads).toBeLessThanOrEqual(30);
});

test("an identity the registry does not list may sign in, and the sweep keeps final states only", async () => {
  const kp = await generateKeyPair(), gone = await agent();
  expect((await grant(kp)).status).toBe(200);
  await withdraw(gone);
  expect((await grant(gone)).status).toBe(403);
  await d.db.run("UPDATE identity_state SET checked_at = 1");
  vi.spyOn(console, "error").mockImplementation(() => {});
  await runJobs(d);
  expect((await d.db.all("SELECT did, state FROM identity_state WHERE did IN ($1, $2)", [kp.did, gone.did]))).toEqual([{ did: gone.did, state: "withdrawn" }]);
});

test("the job asks about paired agents and pauses those whose identity ended; a registry that is down pauses nobody", async () => {
  vi.spyOn(console, "error").mockImplementation(() => {});
  await d.db.run("UPDATE agents SET state = 'unlinked'"); // the agents of the tests above
  const fine = await agent(), gone = await agent(), old = await agent();
  const state = async (kp: KeyPair) => (await d.db.first<{ state: string }>("SELECT state FROM agents WHERE did = $1", [kp.did]))!.state;
  await withdraw(gone);
  await rotate({ previous: old });
  await env.db.run("UPDATE continuity_links SET basis = 'recovery' WHERE previous = $1", [old.did]);
  registryIs((async () => new Response("", { status: 503 })) as typeof fetch);
  await runJobs(d);
  expect(await Promise.all([fine, gone, old].map(state))).toEqual(["active", "active", "active"]);
  registryIs(real);
  await runJobs(d);
  expect(await Promise.all([fine, gone, old].map(state))).toEqual(["active", "paused", "paused"]);
  reads = 0;
  await runJobs(d);
  expect(reads).toBe(0); // asked again only after RECHECK seconds, and never about one that ended
  await d.db.run("UPDATE identity_state SET checked_at = checked_at - $1", [RECHECK + 1]);
  await withdraw(fine);
  await runJobs(d);
  expect(await state(fine)).toBe("paused");
});
