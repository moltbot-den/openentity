import { readFileSync } from "node:fs";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { createServer } from "node:http";
import { adopt as sdkAdopt, keyPairFromSeed, signAttestation, signObject, withdraw as sdkWithdraw } from "@openentity/sdk";
import { run } from "../src/main";
import { resolveSigner } from "../src/wallet";
import { startReal, type Real } from "./real-registry";

// Published throwaway wallet key: it controls nothing and exists only for these tests.
const KEY = "0x" + "11".repeat(32);
const STRANGER = "0x" + "22".repeat(20);
const REGISTRY_8004 = "0x8004a169fb4a3325136eb29fa0ceb6d2e539a432";

let real: Real;
let home: string;
beforeAll(async () => {
  real = await startReal();
}, 60_000); // the in-process registry loads its database; the default 10s hook timeout fails under a loaded machine
afterAll(() => real?.close());
beforeEach(async () => {
  home = await mkdtemp(join(tmpdir(), "oe-real-"));
  process.env.OPENENTITY_HOME = home;
  delete process.env.OPENENTITY_WALLET_KEY;
  real.tamper.request = real.tamper.response = undefined;
  real.owner.address = (await resolveSigner(KEY))!.address;
});
afterEach(() => rm(home, { recursive: true, force: true }));

async function cli(...args: string[]) {
  let out = "";
  let err = "";
  const code = await run(args, { out: (s) => void (out += s), err: (s) => void (err += s) });
  return { code, out, err };
}
const adopt = (...extra: string[]) => cli("adopt", "--name", "Wallet Test", "--agree", "--registry", real.url, "--json", ...extra);
const level = async (eid: string) => (await (await fetch(`${real.url}/v1/entities/${eid}`)).json() as any).level;

describe("adopt --wallet --erc8004 lands at L1 in one command (PRD 7.2)", () => {
  it("a hex key proves the wallet and the ERC-8004 agent against a mocked Base RPC", async () => {
    const r = await adopt("--wallet", KEY, "--erc8004", `eip155:8453:${REGISTRY_8004}:42`);
    expect(r.err).toBe("");
    expect(r.code).toBe(0);
    const out = JSON.parse(r.out);
    expect(out.level).toBe("L1");
    expect(await level(out.eid)).toBe("L1");
    const aliases = (await (await fetch(`${real.url}/v1/entities/${out.eid}`)).json() as any).aliases;
    expect(aliases.map((a: any) => a.type).sort()).toEqual(["erc8004", "wallet"]);
  });

  it("a key file and OPENENTITY_WALLET_KEY work the same", async () => {
    const file = join(home, "wallet.key");
    await writeFile(file, KEY + "\n", { mode: 0o600 });
    const a = JSON.parse((await adopt("--wallet", file)).out);
    expect(a.level).toBe("L1");
    process.env.OPENENTITY_WALLET_KEY = KEY;
    const b = JSON.parse((await adopt("--erc8004", `eip155:8453:${REGISTRY_8004}:7`)).out);
    expect(b.level).toBe("L1");
  });

  it("fails loud when the wallet is not the ERC-8004 owner, and says what to retry", async () => {
    real.owner.address = STRANGER;
    const r = await adopt("--wallet", KEY, "--erc8004", `eip155:8453:${REGISTRY_8004}:9`);
    expect(r.code).not.toBe(0);
    expect(r.err).toMatch(/erc8004 proof failed/);
  });

  it("a bare address is declared only: the entity stays L0 (guard: the proof step is what raises the level)", async () => {
    const r = await adopt("--wallet", "0x" + "33".repeat(20));
    expect(JSON.parse(r.out).level).toBe("L0");
  });

  it("alias add wallet|erc8004 --wallet signs locally", async () => {
    const eid = JSON.parse((await adopt()).out).eid;
    expect(await level(eid)).toBe("L0");
    expect((await cli("alias", "add", "wallet", "--wallet", KEY, "--registry", real.url)).code).toBe(0);
    expect(await level(eid)).toBe("L1");
    expect((await cli("alias", "add", "erc8004", `eip155:8453:${REGISTRY_8004}:5`, "--wallet", KEY, "--registry", real.url)).code).toBe(0);
  });

  it("rejects a value that is neither a key, an address nor a readable file", async () => {
    expect((await adopt("--wallet", join(home, "missing"))).code).not.toBe(0);
  });
});

describe("log audit against a registry that is not openentity.org", () => {
  it("verifies the registry's own document with the key /v1/spec publishes (guard: no lookup of did:web:openentity.org)", async () => {
    await fetch(`${real.url}/v1/entities/did:web:openentity.org/document`); // the registry logs its own document on first read
    await adopt();
    await new Promise((r) => setTimeout(r, 700));
    const rnd = vi.spyOn(Math, "random").mockReturnValue(0); // always leaf 0
    const r = await cli("log", "audit", "1", "--registry", real.url, "--json");
    rnd.mockRestore();
    const checks = JSON.parse(r.out).checks as { name: string; ok: boolean }[];
    expect(checks.find((c) => c.name === "signature did:web:openentity.org")?.ok).toBe(true);
    expect(r.code).toBe(0);
  });
});

describe("verify <eid> proves every record entry is in the log", () => {
  it("passes, then fails when an entry's log index points at another leaf (guard: leaf must cover the entry hash)", async () => {
    const a = JSON.parse((await adopt()).out);
    await new Promise((r) => setTimeout(r, 700)); // the cron incorporates every 200ms
    const ok = await cli("verify", a.eid, "--registry", real.url);
    expect(ok.out).toMatch(/ok\s+record inclusion \(\d+ entries\)/);
    expect(ok.code).toBe(0);
    real.tamper.response = async (req, res) =>
      new URL(req.url).pathname.endsWith("/record") ? Response.json({ ...(await res.json()), log_indexes: [0] }) : res;
    const bad = await cli("verify", a.eid, "--registry", real.url);
    expect(bad.out).toMatch(/FAIL record inclusion/);
    expect(bad.code).toBe(3);
  });
});

describe("verify <eid> just after a write", () => {
  const withTree = (received_at?: string) => async (req: Request, res: Response) => {
    const p = new URL(req.url).pathname;
    if (p.endsWith("/log/sth")) return Response.json({ ...(await res.json()), tree_size: 0 }); // nothing incorporated yet
    if (p.endsWith("/log/entries") && received_at) {
      const b = await res.json() as any;
      return Response.json({ ...b, entries: b.entries.map((e: any) => ({ ...e, leaf: { ...e.leaf, received_at } })) });
    }
    return res;
  };
  it("waits for the log, else says not yet with exit 6; a leaf missing for over 10 minutes still fails (guard)", async () => {
    const a = JSON.parse((await adopt()).out);
    real.tamper.response = withTree();
    const r = await cli("verify", a.eid, "--registry", real.url, "--max-wait", "0");
    expect(r.out).toMatch(/wait log inclusion: .*not yet in the log .*retry in 60 seconds/);
    expect(r.out).toMatch(/NOT YET IN THE LOG/);
    expect(r.out).not.toMatch(/VERIFICATION FAILED/);
    expect(r.code).toBe(6);
    // The next checkpoint comes while it waits: only the first look finds an empty tree.
    const empty = withTree();
    real.tamper.response = async (req, res) => {
      if (new URL(req.url).pathname.endsWith("/log/sth")) real.tamper.response = undefined;
      return empty(req, res);
    };
    const waited = await cli("verify", a.eid, "--registry", real.url, "--max-wait", "3", "--json");
    expect(waited.code).toBe(0);
    expect(waited.err).toMatch(/Waiting up to 3 seconds/);
    expect(JSON.parse(waited.out).pending).toBeUndefined(); // --json stays clean on stdout
    expect((await cli("verify", a.eid, "--max-wait", "soon")).code).toBe(1);
    real.tamper.response = withTree("2026-10-24T00:00:00Z");
    expect((await cli("verify", a.eid, "--registry", real.url)).code).toBe(3);
  });
});

describe("a good signature by somebody the object does not name is never VERIFIED", () => {
  const { cases } = JSON.parse(readFileSync(new URL("../../test-vectors/forged-1/cases.json", import.meta.url), "utf8"));
  it.each(cases as any[])("$name", async (c) => {
    const f = join(home, "o.json");
    await writeFile(f, JSON.stringify(c.object));
    const r = await cli("verify", f, "--registry", real.url);
    expect([r.code, r.out.trim().split("\n").at(-1)]).toEqual(c.unproven ? [3, expect.stringMatching(/^VALID RECORD, RECOVERY NOT PROVEN/)] : c.ok ? [0, "VERIFIED"] : [3, "VERIFICATION FAILED"]);
  });
});

it("a recovery link while the registry does not answer: state unknown, exit 2, not a final no", async () => {
  const { cases } = JSON.parse(readFileSync(new URL("../../test-vectors/forged-1/cases.json", import.meta.url), "utf8")), f = join(home, "o.json");
  await writeFile(f, JSON.stringify(cases.find((c: any) => c.unproven).object));
  const r = await cli("verify", f, "--registry", "http://127.0.0.1:9");
  expect([r.code, r.out.trim().split("\n").at(-1)]).toEqual([2, expect.stringMatching(/^VALID RECORD, STATE UNKNOWN/)]);
});

describe("an identity that is no longer in use is never VERIFIED", () => {
  const nonce = "n".repeat(32), ask = ["--audience", "https://b.example", "--nonce", nonce];
  /** A proof the key signed, and both checks of it. */
  const proof = async (eid: string) => { const f = join(home, `${eid.slice(-8)}.json`); await writeFile(f, (await cli("present", "--eid", eid, "--audience", "https://b.example", "--nonce", nonce, "--registry", real.url)).out); return f; };
  const check = async (eid: string, f: string) => [await cli("verify", eid, "--registry", real.url, "--max-wait", "0"), await cli("verify-presentation", f, ...ask, "--registry", real.url)];
  const first = async () => { const eid = JSON.parse((await adopt()).out).eid as string; return { eid, f: await proof(eid) }; };
  const ends = (rs: { code: number; out: string }[], code: number, last: RegExp) => { for (const r of rs) { expect(r.out).not.toMatch(/^VERIFIED/m); expect(r.out.trim().split("\n").at(-1)).toMatch(last); expect(r.code).toBe(code); } };

  it("withdrawn: says so with the date, exit 3; before that it was fine", async () => {
    const { eid, f } = await first();
    expect((await cli("verify-presentation", f, ...ask, "--registry", real.url)).code).toBe(0);
    await cli("withdraw", "--force", "--registry", real.url);
    ends(await check(eid, f), 3, /^VALID (RECORD|PROOF), WITHDRAWN since 20\d\d-.*do not accept this identity$/);
    const j = JSON.parse((await cli("verify", eid, "--registry", real.url, "--max-wait", "0", "--json")).out);
    expect([j.ok, j.state.state]).toEqual([false, "withdrawn"]);
    const doc = join(home, "doc.json");
    await writeFile(doc, JSON.stringify(await (await fetch(`${real.url}/v1/entities/${eid}/document`)).json()));
    for (const signed of [doc, f]) expect((await cli("verify", signed, "--registry", real.url)).code).toBe(3); // signed just as well
  });
  it("recovered: names the new key, exit 3", async () => {
    const { eid, f } = await first();
    const c = JSON.parse((await cli("rotate", "--registry", real.url, "--json")).out);
    // A real recovery needs a proven wallet or domain; what matters here is the basis the registry reports.
    real.tamper.response = async (req, res) => (new URL(req.url).pathname.endsWith(`/entities/${eid}`) ? Response.json(JSON.parse((await res.text()).replace('"basis":"rotation"', '"basis":"recovery"'))) : res);
    const next = c.did ?? c.successor ?? c.link?.successor;
    ends(await check(eid, f), 3, new RegExp(`RECOVERED to ${next}.*do not accept the old key$`));
  });
  it("rotated: still in use, and names the newest key; once that one withdrew, the old one is withdrawn too", async () => {
    const { eid, f } = await first();
    await cli("rotate", "--registry", real.url);
    for (const r of await check(eid, f)) expect([/VERIFIED|NOT YET IN THE LOG/.test(r.out), /newest key is did:key:/.test(r.out)]).toEqual([true, true]);
    await cli("withdraw", "--force", "--registry", real.url);
    ends(await check(eid, f), 3, /WITHDRAWN since/);
  });
  it("an attestation by an identity that has withdrawn is not VERIFIED either, and --offline never says VERIFIED", async () => {
    const { eid, f } = await first(), file = join(home, "att.json");
    const key = await keyPairFromSeed(Uint8Array.from({ length: 32 }, () => 7)), by = await sdkAdopt(key, { name: "Issuer", registry: real.url });
    await writeFile(file, JSON.stringify(await signAttestation(key, { issuer: by.did, subject: eid, claimType: "capability", claim: { capability: "code-review", evidence_ref: "x" } })));
    const last = (r: { out: string }) => r.out.trim().split("\n").at(-1);
    expect(last(await cli("verify", file, "--registry", real.url))).toBe("VERIFIED");
    await sdkWithdraw(key, { registry: real.url });
    const r = await cli("verify", file, "--registry", real.url);
    expect([r.code, last(r)]).toEqual([3, expect.stringMatching(/^VALID RECORD, WITHDRAWN since/)]);
    const extra = join(home, "extra.json"); // an extra eid that names an identity in use does not help
    await writeFile(extra, JSON.stringify(await signObject({ ...JSON.parse(await readFile(file, "utf8")), proof: undefined, eid }, key)));
    expect((await cli("verify", extra, "--registry", real.url)).code).toBe(3);
    for (const x of [file, f]) expect(last(await cli("verify", x, "--offline"))).toMatch(/^VALID RECORD, STATE NOT CHECKED/);
    const html = createServer((_q, a) => a.writeHead(404).end("<html>Not found")); // some other web server
    await new Promise<void>((ok) => html.listen(0, "127.0.0.1", ok));
    try {
      const at = ["--registry", `http://127.0.0.1:${(html.address() as any).port}`];
      for (const x of [await cli("verify", file, ...at), await cli("verify-presentation", f, ...ask, ...at)]) expect([x.code, last(x)]).toEqual([2, expect.stringMatching(/STATE UNKNOWN/)]);
    } finally { html.close(); }
  });
  it("state unknown: not VERIFIED, exit 2; --offline says that it did not ask", async () => {
    const { f } = await first();
    ends([await cli("verify-presentation", f, ...ask, "--registry", "http://127.0.0.1:9")], 2, /^VALID PROOF, STATE UNKNOWN: /);
    const off = await cli("verify-presentation", f, ...ask, "--offline", "--registry", "http://127.0.0.1:9");
    expect([off.code, off.out.trim().split("\n").at(-1)]).toEqual([0, expect.stringMatching(/^VALID PROOF by did:key:.*STATE NOT CHECKED/)]);
  });
});

describe("withdraw after continuity (spec 9.3)", () => {
  it.each(["rotate", "migrate"])("%s then withdraw: the successor withdraws the inherited Declaration, the predecessor stays active", async (cmd) => {
    const a = JSON.parse((await adopt()).out);
    const c = await cli(cmd, "--registry", real.url, "--json");
    expect(c.err).toBe("");
    expect(c.code).toBe(0);
    const next = JSON.parse(c.out).successor as string;
    const got = (await (await fetch(`${real.url}/v1/entities/${next}`)).json()) as any;
    expect(got.declaration).not.toBeNull();
    expect(got.declaration_inherited_from).toBe(a.eid);
    const w = await cli("withdraw", "--force", "--registry", real.url, "--json");
    expect(w.err).toBe("");
    expect(w.code).toBe(0);
    expect(((await (await fetch(`${real.url}/v1/entities/${next}`)).json()) as any).withdrawn).toBe(true);
    expect(((await (await fetch(`${real.url}/v1/entities/${a.eid}`)).json()) as any).withdrawn).toBe(false);
  });
});

describe("conformance against the real registry app", () => {
  const conf = async () => {
    const r = await cli("conformance", real.url, "--json");
    return { code: r.code, failed: (JSON.parse(r.out).checks as any[]).filter((c) => !c.ok).map((c) => c.name as string) };
  };
  beforeEach(async () => {
    // A few entities so the log has leaves to prove.
    for (let i = 0; i < 3; i++) await adopt();
    await new Promise((r) => setTimeout(r, 700));
  });

  it("passes the unbroken registry", async () => {
    expect(await conf()).toEqual({ code: 0, failed: [] });
  });

  it("passes the write-path checks and withdraws what it made", async () => {
    const r = await cli("conformance", real.url, "--writes", "--json");
    const j = JSON.parse(r.out);
    expect(j.checks.filter((c: any) => !c.ok)).toEqual([]);
    expect(r.code).toBe(0);
    expect(j.created).toBeGreaterThan(0);
  });

  it("fails when the stamp guard is removed (stampless writes reach the handler)", async () => {
    real.tamper.request = (req) => {
      if (req.method !== "POST" || req.headers.has("x-oe-stamp")) return req;
      const h = new Headers(req.headers);
      h.set("x-oe-stamp", "x");
      return new Request(req.url, { method: "POST", headers: h, body: "{}" });
    };
    const r = await conf();
    expect(r.code).toBe(3);
    expect(r.failed).toContain("no Turnstile on agent endpoints");
  });

  it("fails when the log tiles stop matching the leaves", async () => {
    real.tamper.response = async (req, res) => {
      if (!new URL(req.url).pathname.includes("/log/tile/0/")) return res;
      const b = Buffer.from(await res.arrayBuffer());
      b[0] ^= 1;
      return new Response(b, { status: res.status, headers: res.headers });
    };
    const r = await conf();
    expect(r.code).toBe(3);
    expect(r.failed).toContain("tiles match leaves");
  });
});
