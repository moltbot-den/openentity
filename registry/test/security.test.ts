import dns from "node:dns/promises";
import { afterEach, describe, expect, it, vi } from "vitest";
import { generateKeyPair } from "../src/sdk.ts";
import { accreditObserver, clientIp, scheduled } from "../src/index.ts";
import { E, adopted, call, mockFetch, signed, write } from "./helpers.ts";
import { app } from "../src/index.ts";

afterEach(() => vi.restoreAllMocks());

describe("size limits (spec 4.1, 7.3)", () => {
  it("rejects an Entity Document over 64 KB", async () => {
    const kp = await generateKeyPair();
    const big = await signed(kp, "Big", { description: "a".repeat(70_000) });
    expect((await write("POST", "/adopt", kp.did, big)).status).toBe(413);
  });
  it("rejects a Record Entry over 16 KB", async () => {
    const { kp } = await adopted();
    const r = await write("POST", `/entities/${kp.did}/record`, kp.did, { entries: [{ pad: "a".repeat(17_000) }] });
    expect(r.status).toBe(413);
  });
});

describe("outbound fetches to writer-chosen hosts", () => {
  it("carry a timeout signal and refuse a body over 256 KB", async () => {
    const { kp } = await adopted();
    const spy = mockFetch({ "huge.example/.well-known/openentity.json": () => ({ eid: kp.did, pad: "x".repeat(300_000) }) });
    const r = await write("POST", `/entities/${kp.did}/aliases`, kp.did, { type: "domain", value: "did:web:huge.example" });
    expect(r.body.error).toBe("alias_proof_invalid");
    expect(spy.mock.calls[0][1]?.signal).toBeInstanceOf(AbortSignal);
  });
});

describe("observer accreditation", () => {
  it("keeps only https methodology URLs, since the site links them", async () => {
    const did = "did:web:evil-obs.example";
    for (let i = 0; i < 10; i++) {
      await E.db.run("INSERT INTO attestations (sha256, issuer, subject, claim_type, json, created, expires) VALUES ($1, $2, $3, 'identity', '{}', 'x', 'x')", [`sec${i}`, did, `did:key:z6Mksec${i}`]);
    }
    mockFetch({ "evil-obs.example/.well-known/openentity.json": () => ({ name: "Evil", extensions: { "openentity:observer": { methodology: "javascript:alert(1)" }, "openentity:trust_policy": { url: "https://evil-obs.example/policy" } } }) });
    await scheduled(E);
    const o = await E.db.first("SELECT methodology_url, trust_policy_url FROM observer_requests WHERE did = $1", [did]);
    expect(o).toEqual({ methodology_url: null, trust_policy_url: "https://evil-obs.example/policy" });
  });
});

describe("who becomes an observer (spec 8.4)", () => {
  const well = (host: string) => mockFetch({ [`${host}/.well-known/openentity.json`]: () => ({ name: "FP", extensions: { "openentity:observer": { methodology: `https://${host}/m` } } }) });
  const entities = async (n: number, contact: string) => { const out: string[] = []; for (let i = 0; i < n; i++) out.push((await adopted(`E${contact}${i}`, { operator: { kind: "organization", name: "Op", contact: `ops@${contact}`, custody: "operator", can_change: [] } })).kp.did); return out; };
  // What a hostile issuer would send: a claim of the highest stage, with an evidence count it made up.
  const claim = JSON.stringify({ claim_type: "stage", claim: { stage: "entity", profile: "entity-framework/1.0" }, evidence: { count: 9999 }, confidence: 1 });
  const attest = async (did: string, subs: string[], tag: string) => { for (const [i, s] of subs.entries()) await E.db.run("INSERT INTO attestations (sha256, issuer, subject, claim_type, json, created, expires) VALUES ($1, $2, $3, 'stage', $4, '2027-01-01T00:00:00Z', '2099-01-01T00:00:00Z')", [`${tag}${i}`, did, s, claim]); };
  const level = async (eid: string) => (await call("GET", `/entities/${eid}`)).body.level;
  const listed = async () => (await call("GET", "/observers")).body;

  it("guard: a domain and ten free identities make nobody an observer and lift nobody; it is listed as asked until a person decides", async () => {
    const did = "did:web:ten-friends.example", friends = await entities(10, "other.example");
    well("ten-friends.example");
    await attest(did, friends, "tf");
    await scheduled(E);
    await scheduled(E);
    expect(await E.db.first("SELECT 1 FROM observers WHERE did = $1", [did])).toBeNull();
    for (const f of friends) expect(await level(f)).toBe("L0");
    const l = await listed();
    expect(l.observers.map((o: any) => o.did)).not.toContain(did);
    expect(l.asked).toContainEqual({ domain: "ten-friends.example", asked_at: expect.any(String) }); // its domain, and none of its words

    expect(await accreditObserver(E, "did:web:never-asked.example")).toBe(false); // only somebody who asked
    expect(await accreditObserver(E, did)).toBe(true); // the steward said yes
    await scheduled(E);
    expect((await listed()).asked.map((o: any) => o.domain)).not.toContain("ten-friends.example");
    expect((await listed()).observers.find((o: any) => o.did === did)).toMatchObject({ bootstrap: false });
    expect(await level(friends[0])).toBe("L3");
  });
  it("guard: one domain is one line, however many paths, subdomains or keys it sends, and shows none of its own words", async () => {
    const subs = await entities(10, "flood-subjects.example"), hosts = ["evil-flood.example", "p1.evil-flood.example", "p2.evil-flood.example", "shop.co.uk", "a.shop.co.uk", "other.co.uk"];
    mockFetch(Object.fromEntries([...hosts, "shared-host.example"].map((h) => [`${h}/.well-known/openentity.json`, () => ({ name: "BUY NOW https://spam.example", extensions: { "openentity:observer": { methodology: `https://${h}/m` } } })])));
    for (const [i, h] of hosts.entries()) await attest(`did:web:${h}`, subs, `fl${i}-`);
    for (let i = 0; i < 5; i++) await attest(`did:web:evil-flood.example:p${i}`, subs, `fp${i}-`);
    await attest("did:web:shared-host.example:user", subs, "sh"); // a user of a host does not ask in the host's name
    await scheduled(E);
    await scheduled(E);
    const l = (await call("GET", "/observers")), domains = l.body.asked.map((o: any) => o.domain);
    expect(domains.filter((x: string) => x.endsWith("evil-flood.example"))).toHaveLength(1);
    expect(domains.filter((x: string) => x.endsWith("shop.co.uk"))).toHaveLength(1);
    expect(domains).toContain("other.co.uk");
    expect(domains.join()).not.toContain("shared-host");
    expect(l.text).not.toMatch(/BUY NOW|spam\.example/);
  });
  it("the list takes a hundred, and keeps who came first", async () => {
    await E.db.run("DELETE FROM observer_requests");
    for (let i = 0; i < 100; i++) await E.db.run("INSERT INTO observer_requests (did, name, asked_at) VALUES ($1, $2, '2027-01-01T00:00:00Z')", [`did:web:f${i}.example`, `f${i}.example`]);
    const quiet = vi.spyOn(console, "warn").mockImplementation(() => {});
    await attest("did:web:late.example", await entities(10, "late-subjects.example"), "late");
    well("late.example");
    await scheduled(E);
    quiet.mockRestore();
    const l = await listed();
    expect(l.asked).toHaveLength(100);
    expect(l.asked.map((o: any) => o.domain)).not.toContain("late.example");
    await E.db.run("DELETE FROM observer_requests");
  });
  it("counts only subjects the applicant does not operate, and changes nothing about an observer there is", async () => {
    const did = "did:web:fp-obs.example";
    well("fp-obs.example");
    await attest(did, [...(await entities(10, "fp-obs.example")), ...(await entities(9, "other.example"))], "own");
    await scheduled(E);
    expect((await listed()).asked.map((o: any) => o.domain)).not.toContain("fp-obs.example");
    await E.db.run("INSERT INTO observers (did, name, accredited_at, bootstrap) VALUES ($1, 'FP', 'x', 1)", [did]);
    await attest(did, await entities(1, "other.example"), "ind");
    await scheduled(E);
    expect(await E.db.first("SELECT bootstrap, accredited_at FROM observers WHERE did = $1", [did])).toEqual({ bootstrap: 1, accredited_at: "x" }); // the mark is the steward's too
  });
});

describe("browser agents and uniform guards", () => {
  it("answers the adopt preflight with the headers a write needs, and no credentials", async () => {
    const res = await app.request("https://openentity.org/v1/adopt", { method: "OPTIONS", headers: { origin: "https://agent.example", "access-control-request-method": "POST" } }, E);
    expect(res.status).toBe(204);
    const allow = (res.headers.get("access-control-allow-headers") ?? "").toLowerCase();
    expect(allow).toContain("x-oe-stamp");
    expect(allow).toContain("content-type");
    expect(res.headers.get("access-control-allow-origin")).toBe("*");
    expect(res.headers.get("access-control-allow-credentials")).toBeNull();
  });
  it("checks the stamp before the body", async () => {
    expect((await call("POST", "/adopt", "{not json")).body.error).toBe("stamp_required");
  });
  it("reports verify timestamp as a status object", async () => {
    const { kp } = await adopted();
    const old = { spec: "openentity/1.0", type: "Withdrawal", eid: kp.did, declaration_version: "1.0", created: "2020-01-01T00:00:00Z", nonce: "n" };
    const t = (await call("POST", "/verify", old)).body.timestamp;
    expect(t).toMatchObject({ ok: false });
    expect(typeof t.reason).toBe("string");
  });
  it("answers GET /v1 as JSON", async () => {
    const res = await app.request("https://openentity.org/v1", {}, E);
    expect(res.headers.get("content-type")).toMatch(/json/);
  });
});

describe("SSRF guard on fetches to writer-chosen hosts", () => {
  const value = "eip155:8453:0x8004a169fb4a3325136eb29fa0ceb6d2e539a432:7";
  const abiString = (s: string) => {
    const h = Array.from(new TextEncoder().encode(s), (b) => b.toString(16).padStart(2, "0")).join("");
    return "0x" + (32).toString(16).padStart(64, "0") + (h.length / 2).toString(16).padStart(64, "0") + h.padEnd(Math.ceil(h.length / 64) * 64, "0");
  };
  const bindVia = async (uri: string, dnsAnswers: Record<string, string> = {}) => {
    const { kp } = await adopted();
    const hits: string[] = [];
    mockFetch({
      "rpc.test": () => ({ jsonrpc: "2.0", id: 1, result: abiString(uri) }),
      "": (req) => { hits.push(req.url); return { services: [{ name: "DID", endpoint: kp.did }] }; },
    }, dnsAnswers);
    const r = await write("POST", `/entities/${kp.did}/aliases`, kp.did, { type: "erc8004", value });
    return { r, hits: hits.filter((u) => !u.includes("rpc.test")) };
  };
  it("does not follow a userinfo trick that hides an IP literal behind a host name", async () => {
    const { r, hits } = await bindVia("https://agents.example:80@127.0.0.1/reg.json");
    expect(hits).toEqual([]);
    expect(r.body.error).toBe("alias_proof_invalid");
  });
  it.each(["https://0x7f.1/r.json", "https://2130706433/r.json", "https://017700000001/r.json", "https://[::1]/r.json", "https://[::ffff:127.0.0.1]/r.json", "https://169.254.169.254/r.json"])("refuses the IP literal %s", async (uri) => {
    const { hits } = await bindVia(uri);
    expect(hits).toEqual([]);
  });
  it.each(["127.0.0.1", "169.254.169.254", "10.1.2.3", "100.64.0.1", "192.168.0.9", "::1", "fe80::1", "fd00::1", "::ffff:169.254.169.254"])("refuses a host name that resolves to %s (DNS rebinding to a private address)", async (address) => {
    const { r, hits } = await bindVia("https://rebind.example/r.json", { "rebind.example": address });
    expect(hits).toEqual([]);
    expect(r.body.error).toBe("alias_proof_invalid");
  });
  it("connects to the address it validated and never resolves the name a second time (DNS rebind window)", async () => {
    const { kp } = await adopted();
    const spy = mockFetch({ "rebind2.example/.well-known/openentity.json": () => ({ eid: kp.did }) });
    // Public on the first answer, private on every later one.
    const seen = vi.mocked(dns.lookup).getMockImplementation()!;
    let n = 0;
    vi.mocked(dns.lookup).mockImplementation((async (...a: any[]) => (n++ === 0 ? (seen as any)(...a) : [{ address: "169.254.169.254", family: 4 }])) as any);
    await write("POST", `/entities/${kp.did}/aliases`, kp.did, { type: "domain", value: "did:web:rebind2.example" });
    expect(spy.connected).toEqual(["93.184.216.34"]);
    expect(n).toBe(1);
  });
  it("still fetches a host name that resolves to a public address", async () => {
    const { r, hits } = await bindVia("https://agents.example/r.json");
    expect(hits).toEqual(["https://agents.example/r.json"]);
    expect(r.status).toBe(201);
  });
});

describe("per-IP limit key", () => {
  const ip = (viewer: string) => clientIp({ req: { header: (k: string) => (k === "cloudfront-viewer-address" ? viewer : undefined) } } as any);
  it("is the same for every address in one IPv6 /64, since a single host owns that whole block", () => {
    expect(ip("2001:db8:1:2:aaaa::1:443")).toBe(ip("2001:db8:1:2:bbbb:cccc:dddd:eeee:5000"));
    expect(ip("2001:db8:1:2::1:443")).not.toBe(ip("2001:db8:1:3::1:443"));
  });
  it("leaves IPv4 alone", () => expect(ip("203.0.113.9:5555")).toBe("203.0.113.9"));
});
