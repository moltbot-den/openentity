import { beforeEach, describe, expect, it } from "vitest";
import { readFileSync, readdirSync } from "node:fs";
import * as oe from "../src/index.ts";
import { buildDidWebVectors, serialize } from "../scripts/gen-vectors.ts";

const seeded = (n: number) => oe.keyPairFromSeed(Uint8Array.from({ length: 32 }, () => n));
const MBD = "did:web:moltbotden.com", GRC = "did:web:api.clawgrc.com", SMA = "did:web:securemyagent.ai", EVIL = "did:web:evil.example";
const KEYS: Record<string, oe.KeyPair> = { [MBD]: await seeded(10), [GRC]: await seeded(11), [SMA]: await seeded(12), [EVIL]: await seeded(13) };
const SUBJECT = (await seeded(1)).did;
const NOW = new Date();
const ago = (ms: number) => new Date(NOW.getTime() - ms);
const H = 3600_000, D = 24 * H;
const evidence = "0".repeat(64);

const att = (did: string, claimType: string, claim: object, o: { ttlSeconds?: number; now?: Date } = {}) =>
  oe.signAttestation(KEYS[did], { issuer: did, subject: SUBJECT, claimType, claim, now: ago(H), ...o });
const row = async (a: any, rev: any = null, extra = {}) => ({ sha256: await oe.sha256Hex(oe.canonicalize(a)), attestation: a, revocation: rev, revoked_at: rev?.created ?? null, ...extra });

function registry(rows: any[], entity: object = {}) {
  const calls: string[] = [];
  const fetchJson = async (url: string) => {
    calls.push(url);
    if (url.endsWith("/did.json")) {
      const did = `did:web:${new URL(url).host}`;
      return oe.buildDidDocument(did, KEYS[did].publicKey);
    }
    return url.endsWith("/attestations") ? { attestations: rows } : { eid: SUBJECT, level: "L2", withdrawn: false, lineage: { successor: null, successor_link: null }, ...entity };
  };
  return { calls, fetchJson };
}

beforeEach(() => oe.clearTrustCache());

async function full() {
  const old = await att(MBD, "trust_tier", { tier: 1, platform: "m" }, { ttlSeconds: 60 * 86400, now: ago(2 * D) });
  const viol = (policy: string, severity: string) => att(GRC, "custom:clawgrc:violation", { policy, severity, evidence_hash: evidence, observed_at: "2026-10-01T00:00:00Z" });
  const [live, struck] = [await viol("p", "high"), await viol("q", "low")];
  const rev = await oe.signRevocation(KEYS[GRC], struck, { issuer: GRC, reason: "dispute upheld" });
  const rows = [
    await row(old), await row(await att(MBD, "trust_tier", { tier: 3, platform: "m" })), await row(await att(GRC, "trust_tier", { tier: 2, platform: "g" })),
    await row(await att(SMA, "custom:securemyagent:security_posture", { score_band: "A", checks_passed: [], scanner_version: "1", evidence_hash: evidence })),
    await row(live), await row(struck, rev),
  ];
  return { rows, struck };
}

describe("verifyObject(): the signer is the identity the object names", () => {
  const { cases } = JSON.parse(readFileSync(new URL("../../../test-vectors/forged-1/cases.json", import.meta.url), "utf8"));
  it.each(cases as any[])("$name", async (c) => {
    const r = await oe.verifyObject(c.object);
    expect(r.ok, r.error).toBe(c.ok);
    if (c.signer) expect(r.signer).toBe(c.signer);
    if (!c.ok) expect(r.error).toMatch(/^(signed by did:key:\S+, not did:|no proof by the )/);
  });
  it("a wallet in another case is the same signer; an issuer that cannot be resolved is never ok", async () => {
    const a = cases[0].object, kp = await seeded(1), by = await oe.signObject({ ...a, issuer: "did:web:unknown.example" }, { ...kp, did: kp.did });
    expect((await oe.verifyObject(by)).ok).toBe(false);
    const web = { ...by, proof: { ...by.proof, verificationMethod: "did:web:unknown.example#k" } };
    expect((await oe.verifyObject(web, async () => { throw new Error("no such host"); })).ok).toBe(false);
  });
});

describe("identityState(): whether an identity is still in use", () => {
  const { cases } = JSON.parse(readFileSync(new URL("../../../test-vectors/identity-state-1/cases.json", import.meta.url), "utf8"));
  const A = "did:key:z6MkA";
  const fetchOf = (entities: Record<string, any>) => async (url: string) => {
    const e = entities[decodeURIComponent(new URL(url).pathname.split("/v1/entities/")[1])];
    if (e === undefined) throw new oe.OpenEntityError("entity_not_found", "registry 404", 404);
    if (e === "404 page") throw new oe.OpenEntityError("registry_error", "registry 404", 404);
    if (e === "down") throw new oe.OpenEntityError("registry_error", "registry 503", 503);
    return e;
  };
  it.each(cases as any[])("$name", async (c) => {
    const s = await oe.identityState(c.eid ?? A, { registry: "https://r.example", fetchJson: fetchOf(c.entities) });
    expect(s).toMatchObject(c.state);
    if (c.state.state !== "unknown") expect(s).toEqual(c.state);
    else expect(s.error).toBeTruthy();
    expect(oe.endedText(s) === null).toBe(["active", "unlisted"].includes(c.state.state)); // everything else must be refused
  });
  it("verifyPresentation: a good proof by a withdrawn or stolen key is refused when asked for the state, and says so when not", async () => {
    const kp = await seeded(1), nonce = "n".repeat(32), p = await oe.buildPresentation(kp, { audience: "https://b.example", nonce }), ask = { audience: "https://b.example", nonce };
    expect(await oe.verifyPresentation(p, ask)).toMatchObject({ ok: true, state: { state: "not_checked" } });
    const checked = (state: oe.IdentityState) => oe.verifyPresentation(p, { ...ask, checkState: async () => state });
    for (const state of ["active", "unlisted"] as const) expect((await checked({ state })).ok).toBe(true);
    for (const state of ["withdrawn", "recovered", "unknown"] as const) expect(await checked({ state }), state).toMatchObject({ ok: false, state: { state }, errors: [expect.stringContaining(state)] });
  });
});

describe("trust()", () => {
  it("builds the report from registry reads only", async () => {
    const { rows, struck } = await full();
    const reg = registry(rows);
    const r = await oe.trust(SUBJECT, { fetchJson: reg.fetchJson });
    expect([r.ok, r.level, r.withdrawn]).toEqual([true, "L2", false]);
    expect(r.trustTier).toEqual({ [MBD]: 3, [GRC]: 2 });
    expect(r.securityPosture?.score_band).toBe("A");
    expect(r.violations.map((v) => [v.severity, v.policy])).toEqual([["high", "p"]]);
    expect(r.revocations.map((x) => [x.sha256, x.reason])).toEqual([[await oe.sha256Hex(oe.canonicalize(struck)), "dispute upheld"]]);
    expect(reg.calls.every((u) => /^https:\/\/(openentity\.org\/v1\/|moltbotden\.com|api\.clawgrc\.com|securemyagent\.ai)/.test(u))).toBe(true);
  });
  it("caches for five minutes", async () => {
    const reg = registry((await full()).rows);
    const a = await oe.trust(SUBJECT, { fetchJson: reg.fetchJson }), n = reg.calls.length;
    expect(await oe.trust(SUBJECT, { fetchJson: reg.fetchJson })).toBe(a);
    expect(reg.calls.length).toBe(n);
  });
  it("fails closed on a forged claim, a foreign key, a hidden strike, a missing revocation, a wrong subject and a dead registry", async () => {
    const good = await att(MBD, "trust_tier", { tier: 4, platform: "m" });
    const viol = await att(GRC, "custom:clawgrc:violation", { policy: "p", severity: "critical", evidence_hash: evidence, observed_at: "2026-10-01T00:00:00Z" });
    const cases: Record<string, any[]> = {
      "forged claim": [{ ...(await row(good)), attestation: { ...good, claim: { tier: 4, platform: "evil" } } }],
      "signed by another key": [await row(await oe.signAttestation(KEYS[EVIL], { issuer: MBD, subject: SUBJECT, claimType: "trust_tier", claim: { tier: 4, platform: "x" }, now: NOW }))],
      "hidden strike": [await row(viol, await oe.signRevocation(KEYS[MBD], viol, { issuer: GRC }))],
      "revocation not carried": [{ ...(await row(viol)), revoked_at: "2026-10-02T00:00:00Z" }],
      "wrong subject": [await row(await oe.signAttestation(KEYS[MBD], { issuer: MBD, subject: SUBJECT.slice(0, -1) + "x", claimType: "trust_tier", claim: { tier: 4, platform: "x" }, now: NOW }))],
    };
    for (const [name, rows] of Object.entries(cases)) {
      oe.clearTrustCache();
      const r = await oe.trust(SUBJECT, { fetchJson: registry(rows).fetchJson });
      expect([name, r.ok, !!r.error, r.trustTier, r.level]).toEqual([name, false, true, {}, undefined]);
    }
    expect((await oe.trust(SUBJECT, { fetchJson: async () => { throw new Error("registry down"); } })).ok).toBe(false);
    expect((await oe.trust("not-a-did", { fetchJson: registry([]).fetchJson })).ok).toBe(false);
    expect((await oe.trust(SUBJECT, { fetchJson: registry([], { eid: "did:key:other" }).fetchJson })).ok).toBe(false);
  });
  it("ignores expired attestations and issuers it does not read, without fetching them", async () => {
    const expired = await att(MBD, "trust_tier", { tier: 4, platform: "m" }, { ttlSeconds: 86400, now: ago(3 * D) });
    const reg = registry([await row(expired), await row(await att(EVIL, "trust_tier", { tier: 4, platform: "x" }))]);
    const r = await oe.trust(SUBJECT, { fetchJson: reg.fetchJson });
    expect([r.ok, r.trustTier]).toEqual([true, {}]);
    expect(reg.calls.some((u) => u.includes("evil.example"))).toBe(false);
  });
  it("guard: a recovered identity, one whose newest key withdrew and one in an unknown state are not trusted", async () => {
    const next = "did:key:z6MkNext", to = (basis: string) => ({ lineage: { successor: next, successor_link: { basis, link: { created: "2027-01-02T00:00:00Z" } } } });
    const read = async (entity: object, after: object) => {
      oe.clearTrustCache();
      const reg = registry([], entity);
      return oe.trust(SUBJECT, { fetchJson: async (u) => (u.endsWith(next) ? { eid: next, ...after } : reg.fetchJson(u)) });
    };
    const live = { withdrawn: false, lineage: { successor: null } };
    expect(await read(to("recovery"), live)).toMatchObject({ ok: false, state: { state: "recovered", successor: next } });
    expect(await read(to("rotation"), { withdrawn: true, withdrawn_at: "x" })).toMatchObject({ ok: false, withdrawn: true, state: { state: "withdrawn", successor: next } });
    expect(await read(to("rotation"), live)).toMatchObject({ ok: true, state: { state: "active", successor: next } });
    expect(await read({ lineage: undefined }, live)).toMatchObject({ ok: false, state: { state: "unknown" } });
  });
  it("reports withdrawn", async () => {
    expect((await oe.trust(SUBJECT, { fetchJson: registry([], { withdrawn: true }).fetchJson }))).toMatchObject({ withdrawn: true, ok: false });
  });
});

describe("did:web issuer vectors (test-vectors/did-web-1)", () => {
  const dir = new URL("../../../test-vectors/", import.meta.url);
  const V = JSON.parse(readFileSync(new URL("did-web-1/vectors.json", dir), "utf8"));
  it("committed files equal a fresh deterministic generation", async () => {
    const fresh = await buildDidWebVectors();
    expect(readdirSync(new URL("did-web-1/", dir)).filter((f) => f.endsWith(".json")).map((f) => `did-web-1/${f}`).sort()).toEqual(Object.keys(fresh).sort());
    for (const [path, v] of Object.entries(fresh)) expect(readFileSync(new URL(path, dir), "utf8"), path).toBe(serialize(v));
  });
  it.each(V.cases as { name: string }[])("$name", async (c: any) => {
    const urls: string[] = [];
    const r = await oe.verifyObject(c.attestation, oe.didWebResolver(async (url) => (urls.push(url), url === c.url ? c.document : undefined)));
    expect([urls, r.ok ? { ok: true, signer: r.signer } : { ok: false }]).toEqual([[c.url], c.expect]);
  });
});
