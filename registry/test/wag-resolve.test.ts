import { afterEach, describe, expect, it, vi } from "vitest";
import { signObject } from "../src/sdk.ts";
import { E, adopted, call, later, write } from "./helpers.ts";

const ISS = "https://account.openentity.org/wag";
const ext = (...identities: { iss: string; sub: string }[]) => ({ extensions: { "openentity:wag": { version: 1, identities } } });
const find = async (iss: string, sub: string) => call("GET", `/resolve/wag?iss=${encodeURIComponent(iss)}&sub=${encodeURIComponent(sub)}`);

afterEach(() => vi.useRealTimers());

describe("GET /resolve/wag (spec/wag-profile.md section 5)", () => {
  it("lists the entities whose own document names the pair, as unconfirmed statements, and follows document updates", async () => {
    const sub = "wimse://example.test/agent/a1";
    const { kp, document } = await adopted("Wag Wendy", ext({ iss: ISS, sub }));
    await adopted("Other Olly", ext({ iss: ISS, sub: "other" }));
    const r = await find(ISS, sub);
    expect(r.status).toBe(200);
    expect(r.body).toMatchObject({ iss: ISS, sub, status: "unconfirmed", entities: [{ eid: kp.did }] });
    expect(r.body.note).toMatch(/not confirmed/);

    // Exact strings only: a different case or a trailing slash is another identity.
    expect((await find(ISS.replace("/wag", "/WAG"), sub)).body.entities).toEqual([]);
    expect((await find(`${ISS}/`, sub)).body.entities).toEqual([]);

    // The current document decides: dropping the listing withdraws it.
    const { proof: _p, ...base } = document as any;
    const next = await signObject({ ...base, seq: 2, updated: later(60), extensions: undefined }, kp);
    expect((await write("PUT", `/entities/${kp.did}/document`, kp.did, next)).status).toBe(200);
    expect((await find(ISS, sub)).body.entities).toEqual([]);
  });

  it("leaves out an identity that was replaced: its successor answers for the pair", async () => {
    const { kp } = await adopted("Wag Rosa", ext({ iss: ISS, sub: "moved" })), next = await adopted("Wag Rosa", ext({ iss: ISS, sub: "moved" }));
    await E.db.run("UPDATE entities SET successor_eid = $1 WHERE eid = $2", [next.kp.did, kp.did]);
    expect((await find(ISS, "moved")).body.entities).toEqual([{ eid: next.kp.did }]);
  });

  it("indexes nothing from a malformed extension, needs no auth, and refuses bad queries", async () => {
    await adopted("Bad Bella", { extensions: { "openentity:wag": { version: 1, identities: [{ iss: ISS, sub: "ok" }, { iss: "http://insecure.test", sub: "x" }] } } });
    expect((await find(ISS, "ok")).body.entities).toEqual([]);
    expect((await call("GET", "/resolve/wag")).status).toBe(400);
    expect((await find("http://insecure.test", "x")).status).toBe(400);
    expect((await find(`${ISS}?x=1`, "x")).status).toBe(400);
    expect((await find(ISS, "")).status).toBe(400);
  });

  it("shares the resolve rate limit and does not shadow /resolve/:did", async () => {
    // Pin the clock mid-minute: calls that straddle a minute boundary reset the per-minute counter and flake.
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date(Math.floor(Date.now() / 60000) * 60000 + 5000));
    const { kp } = await adopted();
    expect((await call("GET", `/resolve/${kp.did}`)).body.didDocument.id).toBe(kp.did);
    let limited = 0;
    for (let i = 0; i < 70; i++) if ((await find(ISS, `rl-${i}`)).status === 429) limited++;
    expect(limited).toBeGreaterThan(0);
  });
});
