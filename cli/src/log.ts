import { readFile } from "node:fs/promises";
import {
  endedText,
  identityState,
  type IdentityState,
  OpenEntityError,
  base58btcDecode,
  canonicalize,
  DECLARATION_SHA256,
  leafHash,
  parseJson,
  recordEntryHash,
  validate,
  verifyInclusion,
  verifyNote,
  verifyObject,
  verifyProof,
  type Resolver,
} from "@openentity/sdk";
import { ed25519Keys, resolveDid, resolver } from "./did";
import { CliError, EXIT, usage } from "./errors";
import { fetchJson, inPath, Registry, type Obj } from "./http";
import { regUrl, type Ctx, type Result } from "./store";

/** The registry signs a checkpoint at least every 10 minutes (spec 10.3), usually every minute. Past this a missing leaf is a failure. */
const PENDING_MS = 10 * 60_000;
const unhex = (h: string) => new Uint8Array(Buffer.from(h, "hex"));
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const pretty = (o: unknown) => JSON.stringify(o, null, 2);

export async function resolveCmd({ args }: Ctx): Promise<Result> {
  if (!args[0]) throw usage("resolve <did>");
  const doc = await resolveDid(args[0]);
  return { json: doc, text: pretty(doc) };
}

// --- checkpoint and inclusion ---

/** Verify the signed checkpoint note against the registry key published at /v1/spec. */
export async function checkpointCheck(reg: Registry): Promise<{ ok: boolean; detail: string; sth: Obj }> {
  const [spec, sth] = await Promise.all([reg.spec(), reg.get("/v1/log/sth")]);
  const key = spec.registry?.publicKeyMultibase;
  const origin = spec.registry?.log_origin ?? "openentity.org/log";
  if (!key) return { ok: false, detail: "registry publishes no checkpoint key in /v1/spec", sth };
  const pk = base58btcDecode(key.slice(1)).slice(-32);
  const ok = await verifyNote(sth.signature, origin, pk).catch(() => false);
  return { ok, detail: ok ? `checkpoint signature valid, tree size ${sth.tree_size}` : "checkpoint signature INVALID", sth };
}

export async function inclusionCheck(reg: Registry, index: number, sth: Obj): Promise<{ ok: boolean; detail: string; leaf?: Obj; pending?: boolean }> {
  if (index >= sth.tree_size) {
    const leaf: Obj | undefined = (await reg.get(`/v1/log/entries?start=${index}&end=${index + 1}`)).entries?.[0]?.leaf;
    const age = Date.now() - Date.parse(leaf?.received_at ?? "");
    if (leaf && age < PENDING_MS) return { ok: true, pending: true, leaf, detail: `leaf ${index} is not yet in the log (signed tree size ${sth.tree_size}); retry in 60 seconds` };
    return { ok: false, leaf, detail: `leaf ${index} is not in the signed tree of ${sth.tree_size}${leaf ? `, though the registry took it at ${leaf.received_at}` : ""}` };
  }
  const [{ entries }, p] = await Promise.all([reg.get(`/v1/log/entries?start=${index}&end=${index + 1}`), reg.get(`/v1/log/proof/${index}?tree_size=${sth.tree_size}`)]);
  const leaf = entries?.[0]?.leaf;
  if (!leaf) return { ok: false, detail: `no log entry at ${index}` };
  const lh = await leafHash(new TextEncoder().encode(canonicalize(leaf)));
  const ok = hex(lh) === p.leaf_hash && (await verifyInclusion(index, sth.tree_size, lh, p.proof.map(unhex), unhex(sth.root_hash)));
  return { ok, detail: ok ? `leaf ${index} included in tree of ${sth.tree_size}` : `inclusion proof for leaf ${index} FAILED`, leaf };
}

/** The registry's own did:web names openentity.org, but a registry that is not openentity.org signs with the key its /v1/spec publishes. */
async function registryResolver(reg: Registry): Promise<Resolver> {
  const mb = (await reg.spec()).registry?.publicKeyMultibase;
  return (did) => (did.split("#")[0] === "did:web:openentity.org" && mb ? Promise.resolve({ ed25519: ed25519Keys({ verificationMethod: [{ publicKeyMultibase: mb }] }) }) : resolver(did));
}

export async function logCmd({ args, v }: Ctx): Promise<Result> {
  const reg = new Registry(regUrl(v));
  const [sub, arg] = args;
  if (sub === "checkpoint") {
    const c = await checkpointCheck(reg);
    const out = { ...c.sth, verified: c.ok, detail: c.detail };
    if (!c.ok) return { json: out, text: `${c.detail}\n${pretty(c.sth)}`, code: EXIT.VERIFY };
    return { json: out, text: `${c.detail}\nroot ${c.sth.root_hash}\n${c.sth.signature}` };
  }
  if (sub === "proof") {
    const i = Number(arg);
    if (!Number.isInteger(i) || i < 0) throw usage("log proof <index>");
    const { sth } = await checkpointCheck(reg);
    const r = await inclusionCheck(reg, i, sth);
    if (r.pending) return { json: { index: i, tree_size: sth.tree_size, pending: true, retry_after_seconds: 60, leaf: r.leaf }, text: r.detail, code: EXIT.PENDING };
    const proof = await reg.get(`/v1/log/proof/${i}?tree_size=${sth.tree_size}`);
    return { json: { ...proof, verified: r.ok, leaf: r.leaf }, text: `${r.detail}\n${pretty(proof)}`, code: r.ok ? 0 : EXIT.VERIFY };
  }
  if (sub === "audit") {
    const n = Number(arg ?? 5);
    if (!Number.isInteger(n) || n < 1) throw usage("log audit <n>");
    const c = await checkpointCheck(reg);
    const checks = [{ name: "checkpoint", ok: c.ok, detail: c.detail }];
    const size: number = c.sth.tree_size;
    const res = await registryResolver(reg);
    for (let k = 0; k < Math.min(n, size); k++) {
      const i = Math.floor(Math.random() * size);
      const r = await inclusionCheck(reg, i, c.sth);
      checks.push({ name: `inclusion ${i}`, ok: r.ok, detail: r.detail });
      if (r.ok && r.leaf?.eid) {
        // Object signature: the entity's current document must verify under its own key.
        try {
          const d = await reg.get(`/v1/entities/${inPath(r.leaf.eid)}/document`);
          const s = await verifyObject(d, res);
          checks.push({ name: `signature ${r.leaf.eid}`, ok: s.ok, detail: s.ok ? "document signature valid" : `document signature invalid: ${s.error}` });
        } catch (e: any) {
          checks.push({ name: `signature ${r.leaf.eid}`, ok: false, detail: e.message });
        }
      }
    }
    const ok = checks.every((x) => x.ok);
    return { json: { ok, checks }, text: checks.map((x) => `${x.ok ? "ok  " : "FAIL"} ${x.name}: ${x.detail}`).join("\n"), code: ok ? 0 : EXIT.VERIFY };
  }
  throw usage("log checkpoint|proof <index>|audit <n>");
}

// --- verify ---

/** identityState over this tool's own HTTP (proxy, timeout), with the registry's error code where the SDK looks for it. */
export const askState = (eid: string, registry: string): Promise<IdentityState> =>
  identityState(eid, { registry, fetchJson: (u) => fetchJson(u).catch((e) => { throw new OpenEntityError(e.registryCode ?? "registry_error", e.message, e.status); }) });

/** The last line for an identity that must not be accepted: what it signed is valid, and it is not in use. */
export const verdict = (s: IdentityState, what: "RECORD" | "PROOF"): string =>
  s.state === "withdrawn" ? `VALID ${what}, WITHDRAWN${s.since ? ` since ${s.since}` : ""}: do not accept this identity`
  : s.state === "recovered" ? `VALID ${what}, RECOVERED to ${s.successor}${s.since ? ` since ${s.since}` : ""}: do not accept the old key`
  : `VALID ${what}, STATE UNKNOWN: ${s.error}. Do not accept this identity yet; try again`;
/** 3 for an identity that is withdrawn or recovered, 2 when its state could not be read, else 0. */
export const stateCode = (s: IdentityState): number => (s.state === "withdrawn" || s.state === "recovered" ? EXIT.VERIFY : s.state === "unknown" ? EXIT.NETWORK : 0);

interface Check {
  name: string;
  ok: boolean;
  /** Written moments ago and not yet under a signed checkpoint: neither proven nor wrong. */
  pending?: boolean;
  detail?: string;
}

const typeOf = (o: Obj): string | undefined => o.type ?? (o.layers && o.keys ? "EntityDocument" : undefined);
const signerOk = (signer: string | undefined, eid: string) => !!signer && signer.split("#")[0] === eid;

/** `by`, when given, receives the DID that signed, once it is proven to be the one the object names. */
async function verifyOne(o: Obj, by?: (did: string) => void): Promise<Check[]> {
  const type = typeOf(o);
  if (!type) return [{ name: "type", ok: false, detail: "cannot tell what kind of object this is" }];
  const checks: Check[] = [];
  const schema = validate(type as any, o);
  checks.push({ name: `${type} schema`, ok: schema.ok, detail: schema.errors?.join("; ") });
  if (type === "ContinuityLink") {
    const { proofs, ...bare } = o;
    for (const [i, p] of (proofs ?? []).entries()) {
      const r = await verifyProof(bare, p, resolver);
      checks.push({ name: `link proof ${i} (${p.verificationMethod})`, ok: r.ok, detail: r.error });
    }
    if (!proofs?.length) checks.push({ name: "link proofs", ok: false, detail: "none" });
    const all = await verifyObject(o as any, resolver);
    checks.push({ name: o.basis === "recovery" ? "signed by the successor" : "signed by the previous key and the successor", ok: all.ok, detail: all.error });
    if (all.ok) by?.(all.signer!);
    return checks;
  }
  const r = await verifyObject(o as any, resolver);
  checks.push({ name: "signature", ok: r.ok, detail: r.error });
  if (r.ok) {
    checks.push({ name: ["Attestation", "Revocation", "Dispute"].includes(type) ? "signed by the issuer" : "signed by the EID", ok: true, detail: r.signer }); // verifyObject refuses any other signer
    by?.(r.signer!);
  }
  if (type === "Declaration" && o.declaration_version === "1.0") {
    checks.push({ name: "declaration text hash", ok: o.text_sha256 === DECLARATION_SHA256, detail: o.text_sha256 });
  }
  return checks;
}

/** Chain check (spec 7.4). A redacted placeholder `{seq, prev, redacted, hash, redaction?}` links like an entry; its own
 * signature is gone, so it is trusted only as far as the next entry's `prev` and, when present, the entity's signed Redaction. */
export async function verifyRecord(entries: Obj[], eid: string): Promise<Check[]> {
  const checks: Check[] = [];
  let prev: Obj | undefined;
  for (const e of entries) {
    const bad: string[] = [];
    if (e.seq !== (prev ? prev.seq + 1 : 1)) bad.push(`seq ${e.seq} breaks the sequence`);
    const wantPrev = prev ? (prev.redacted ? prev.hash : await recordEntryHash(prev)) : null;
    if (e.prev !== wantPrev) bad.push("prev hash breaks the chain");
    if (e.redacted) {
      if (!/^[0-9a-f]{64}$/.test(e.hash ?? "")) bad.push("placeholder hash is not SHA-256 hex");
      if (e.redaction) {
        const r = e.redaction, s = await verifyObject(r, resolver);
        if (!s.ok || !signerOk(s.signer, eid) || r.eid !== eid || r.seq !== e.seq || r.entry_sha256 !== e.hash) bad.push("redaction is not the entity's signed request for this entry");
      }
    } else {
      if (e.eid !== eid) bad.push("eid mismatch");
      const s = await verifyObject(e as any, resolver);
      if (!s.ok) bad.push(`signature: ${s.error}`);
    }
    if (bad.length) checks.push({ name: `record entry ${e.seq}`, ok: false, detail: bad.join("; ") });
    prev = e;
  }
  checks.push({ name: `record chain (${entries.length} entries)`, ok: checks.length === 0 });
  return checks;
}

/** Checks, and while something is only not yet in the log, waits for the next checkpoint (about a minute) and checks again. */
export async function verifyCmd(c: Ctx): Promise<Result> {
  const wait = Number(c.v["max-wait"] ?? 90);
  if (!Number.isInteger(wait) || wait < 0 || wait > 600) throw usage("--max-wait is a number of seconds from 0 to 600");
  const until = Date.now() + wait * 1000;
  let r = await verifyOnce(c);
  if (r.code === EXIT.PENDING && wait) c.say?.(`Written moments ago and not yet in the log. Waiting up to ${wait} seconds (--max-wait 0 does not wait)...`);
  while (r.code === EXIT.PENDING && Date.now() < until) {
    await new Promise((ok) => setTimeout(ok, Math.min(10_000, until - Date.now())));
    r = await verifyOnce(c);
  }
  return r;
}

async function verifyOnce({ args, v }: Ctx): Promise<Result> {
  const target = args[0];
  if (!target) throw usage("verify <file-or-url-or-eid>");
  let checks: Check[] = [], state: IdentityState | undefined, unproven = false;
  if (/^(did:|eid:)/.test(target)) {
    const reg = new Registry(regUrl(v));
    const ent = await reg.get(`/v1/entities/${inPath(target)}`);
    const eid: string = ent.document?.eid ?? target;
    state = await askState(target, reg.base);
    checks.push(...(await verifyOne(ent.document)));
    if (ent.declaration) checks.push(...(await verifyOne(ent.declaration)));
    else checks.push({ name: "declaration", ok: false, detail: "registry returned no Declaration" });
    const rec = await reg.record(eid).catch(() => ({ entries: [] as Obj[], log_indexes: [] }));
    checks.push(...(await verifyRecord(rec.entries, eid)));
    const idx = ent.log_index ?? ent.declaration_log_index;
    if (idx !== undefined) {
      try {
        const c = await checkpointCheck(reg);
        checks.push({ name: "checkpoint", ok: c.ok, detail: c.detail });
        const inc = await inclusionCheck(reg, idx, c.sth);
        checks.push({ name: "log inclusion", ok: inc.ok, detail: inc.detail, ...(inc.pending ? { pending: true } : {}) });
        // Every record entry's leaf must be in the same tree and cover the entry's hash (a placeholder keeps its hash).
        const bad: string[] = [], wait: string[] = [];
        for (const [k, e] of rec.entries.entries()) {
          const i = rec.log_indexes[k];
          const r = i == null ? null : await inclusionCheck(reg, i, c.sth);
          if (!r?.ok || r.leaf?.object_sha256 !== (e.redacted ? e.hash : await recordEntryHash(e))) bad.push(String(e.seq));
          else if (r.pending) wait.push(String(e.seq));
        }
        if (rec.entries.length) checks.push({ name: `record inclusion (${rec.entries.length} entries)`, ok: !bad.length, detail: bad.length ? `failed for ${bad.join(", ")}` : wait.length ? `entry ${wait.join(", ")} not yet in the log; retry in 60 seconds` : undefined, ...(wait.length && !bad.length ? { pending: true } : {}) });
      } catch (e: any) {
        checks.push({ name: "log inclusion", ok: false, detail: e.message });
      }
    } else checks.push({ name: "log inclusion", ok: false, detail: "registry did not report a log index" });
  } else {
    let obj: Obj;
    if (/^https?:\/\//.test(target)) obj = await fetchJson(target);
    else {
      try {
        obj = parseJson(await readFile(target, "utf8")) as Obj;
      } catch (e: any) {
        throw new CliError(EXIT.USAGE, `cannot read ${target}: ${e.message}`);
      }
    }
    let signer: string | undefined;
    checks = await verifyOne(obj, (did) => void (signer = did));
    // A key keeps signing after its identity has ended, so ask about whoever signed it. --offline does not, and the last line says so.
    if (!v.offline && signer && checks.every((c) => c.ok)) state = await askState(signer, regUrl(v));
    // A recovery link holds only the new key's word. The registry saw the domain or wallet proof, so its record of the old identity decides.
    if (obj.type === "ContinuityLink" && obj.basis === "recovery" && checks.every((c) => c.ok)) {
      const old = v.offline ? undefined : await askState(String(obj.previous), regUrl(v));
      if (old?.state === "unknown") state = old; // it did not answer, which is not a no
      else unproven = !(old?.state === "recovered" && old.successor === obj.successor);
      if (unproven) checks.push({ name: "recovery", ok: false, detail: v.offline ? "not checked" : `the registry does not show ${obj.successor} as the recovery of ${obj.previous}` });
    }
  }
  const ended = state ? endedText(state) : null;
  if (state) checks.push({ name: "in use", ok: !ended, detail: ended ?? (state.state === "unlisted" ? "this registry does not list the signer, so it was never withdrawn there" : state.successor ? `rotated; its newest key is ${state.successor}` : undefined) });
  const signed = checks.every((c) => c.ok || c.name === "in use"), ok = signed && !ended;
  const pending = ok && checks.some((c) => c.pending);
  return {
    json: { target, ok, state: state ?? { state: "not_checked" }, ...(pending ? { pending, retry_after_seconds: 60 } : {}), checks },
    text: checks.map((c) => `${c.ok ? (c.pending ? "wait" : "ok  ") : "FAIL"} ${c.name}${c.detail ? `: ${c.detail}` : ""}`).join("\n") + `\n${pending ? "NOT YET IN THE LOG. Everything else is verified. Run verify again in 60 seconds" : ok ? (state ? "VERIFIED" : "VALID RECORD, STATE NOT CHECKED: whoever signed it may be withdrawn") : unproven ? "VALID RECORD, RECOVERY NOT PROVEN: anybody can sign this about somebody else" : signed ? verdict(state!, "RECORD") : "VERIFICATION FAILED"}`,
    code: pending ? EXIT.PENDING : signed && ended ? stateCode(state!) : ok ? 0 : EXIT.VERIFY,
  };
}
