import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import * as oe from "../src/index.ts";
import { buildWagVectors } from "../scripts/gen-wag-vectors.ts";
import { serialize } from "../scripts/gen-vectors.ts";

const dir = new URL("../../../test-vectors/", import.meta.url);
const V = JSON.parse(readFileSync(new URL("wag-1/vectors.json", dir), "utf8"));

describe("wag-1 vectors", () => {
  it("the committed file equals a fresh deterministic generation", async () => {
    const fresh = await buildWagVectors();
    expect(readFileSync(new URL("wag-1/vectors.json", dir), "utf8")).toBe(serialize(fresh["wag-1/vectors.json"]));
  });
  it("covers every error code and every result", () => {
    const errors = new Set(V.verify.filter((c: any) => !c.expect.ok).map((c: any) => c.expect.error));
    expect([...errors].sort()).toEqual(["bad_alg", "bad_signature", "bad_type", "expired", "malformed", "missing_claim", "not_yet_valid", "too_long", "unknown_key", "wrong_audience", "wrong_issuer"]);
    expect([...new Set(V.entity.map((c: any) => c.expect.result))].sort()).toEqual(["confirmed", "mismatch", "none", "unconfirmed"]);
  });
});

describe("verifyWag", () => {
  for (const c of V.verify)
    it(c.name, () => {
      const r = oe.verifyWag(c.grant, { ...V.context, ...c.context });
      expect(r.ok ? { ok: true, claims: r.claims, header: r.header } : { ok: false, error: r.error }, r.ok ? "" : r.message).toEqual(c.expect);
    });
  it("now defaults to the clock", () => {
    const now = Math.floor(Date.now() / 1000);
    const r = oe.verifyWag(V.verify[0].grant, { ...V.context, now: undefined });
    expect(now).toBeGreaterThan(V.context.now); // the vector grant is long expired in real time
    expect(r).toMatchObject({ ok: false, error: "expired" });
  });
});

describe("wagEntity", () => {
  for (const c of V.entity)
    it(c.name, async () => {
      expect(await oe.wagEntity(c.claims, c.document)).toEqual(c.expect);
    });
});
