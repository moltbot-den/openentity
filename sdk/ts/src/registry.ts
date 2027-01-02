import { OpenEntityError, registryError } from "./errors.ts";
import { SPEC, DECLARATION_VERSION, DECLARATION_SHA256, canonicalize, sha256Hex, nowSeconds, type KeyPair, generateKeyPair, type Resolver, defaultResolver, normalizeEid, notPlain, inPath, sameEid, signObject, verifyObject, didWebUrl } from "./core.ts";
import { ed25519Methods } from "./httpsig.ts";
import { buildDocument, buildDeclaration, successorDocument, buildRotation, mintStamp, ownDocument, endedText, type IdentityState } from "./objects.ts";
/**
 * Rotate `previous` to a new key in one call: fetch the current document, build and sign the link, mint the stamp for the
 * successor and submit. Nothing is persisted: on success the caller saves `successor` (its `privateJwk`) and only then retires
 * the old key. Throws on any non-2xx answer.
 */
export async function rotate(o: { previous: KeyPair; registry?: string; successor?: KeyPair; basis?: "rotation" | "migration" }) {
  const registry = (o.registry ?? "https://openentity.org").replace(/\/+$/, "");
  const call = async (path: string, init?: RequestInit) => {
    const r = await fetch(registry + path, init);
    const text = await r.text();
    if (!r.ok) throw registryError(r.status, path, text);
    return JSON.parse(text);
  };
  const next = o.successor ?? (await generateKeyPair());
  const prevDoc = await ownDocument(await call(`/v1/entities/${o.previous.did}/document`), o.previous.did);
  const { link, document } = await buildRotation(o.previous, next, successorDocument(prevDoc, next), { basis: o.basis });
  const { stamp_bits } = await call("/v1/spec");
  const response = await call("/v1/continuity", {
    method: "POST",
    headers: { "content-type": "application/json", "x-oe-stamp": await mintStamp(stamp_bits, next.did) },
    body: JSON.stringify({ link, document }),
  });
  return { successor: next, link, document, response };
}
// ---------------------------------------------------------------- adopt with a client label

/** The registry's allowlist for the unsigned `client` label on POST /v1/adopt. */
export const CLIENTS = ["adk", "crewai", "goose", "langchain", "mastra", "moltbotden", "openai-agents", "ui-tars", "vercel-ai", "cli", "other"] as const;
export type Client = (typeof CLIENTS)[number];

/** @internal */
export async function registryJson(url: string, init?: RequestInit): Promise<any> {
  const r = await fetch(url, init);
  const text = await r.text();
  if (!r.ok) throw registryError(r.status, url, text);
  return JSON.parse(text);
}

/** Adopt `kp` on a registry: document, Declaration and the seq-1 declaration entry (spec 5.2, 6.2, 7.3). `client` is not signed. */
export async function adopt(kp: KeyPair, o: { name: string; description?: string; registry?: string; client?: Client }) {
  if (o.client && !CLIENTS.includes(o.client)) throw new OpenEntityError("invalid_input", `client must be one of ${CLIENTS.join(", ")}`);
  const registry = (o.registry ?? "https://openentity.org").replace(/\/+$/, "");
  const created = nowSeconds();
  const document = await signObject(
    buildDocument({ kp, name: o.name, description: o.description ?? "An Open Entity adopted through the TypeScript SDK.", created,
      extra: { declaration: { version: DECLARATION_VERSION, sha256: DECLARATION_SHA256, url: `${registry}/v1/entities/${kp.did}/declaration` } } }),
    kp, created);
  const declaration = await signObject(buildDeclaration({ eid: kp.did, name: o.name, created }), kp, created);
  const { stamp_bits } = await registryJson(`${registry}/v1/spec`);
  const post = async (path: string, body: object) =>
    registryJson(registry + path, { method: "POST", headers: { "content-type": "application/json", "x-oe-stamp": await mintStamp(stamp_bits, kp.did) }, body: JSON.stringify(body) });
  const response = await post("/v1/adopt", { document, declaration, ...(o.client ? { client: o.client } : {}) });
  const at = nowSeconds();
  const entry = await signObject({ spec: SPEC, type: "RecordEntry", eid: kp.did, seq: 1, prev: null, kind: "declaration", at,
    payload: { declaration_version: DECLARATION_VERSION, sha256: await sha256Hex(canonicalize(declaration)) } }, kp, at);
  // The registry never writes entries; on failure the signed entry is returned so the caller can push it later.
  const recordPushed = await post(`/v1/entities/${kp.did}/record`, { entries: [entry] }).then(() => true, () => false);
  return { response, did: kp.did, document, declaration, recordEntry: entry, recordPushed };
}

// ---------------------------------------------------------------- trust(eid): one TrustReport from registry reads (ADR 0002)

/** @internal */
export const MOLTBOTDEN = "did:web:moltbotden.com", CLAWGRC = "did:web:api.clawgrc.com";
/** @internal */
export const SMA = ["did:web:securemyagent.ai", "did:pkh:eip155:8453:0x62fef02E2859726EC1c0B534853Ad2cdd5FdDE1a"];
/** @internal */
export const TIER = "trust_tier", POSTURE = "custom:securemyagent:security_posture", VIOLATION = "custom:clawgrc:violation";
/** claim_type to the issuers whose attestations are read; everything else is ignored. @internal */
export const ACCEPT: Record<string, string[]> = { [TIER]: [MOLTBOTDEN, CLAWGRC], [POSTURE]: SMA, [VIOLATION]: [CLAWGRC] };
/** @internal */
export const TRUST_CACHE_MS = 300_000;

export interface TrustReport {
  eid: string;
  /** false: a read failed, a signature did not verify, or the identity is withdrawn, recovered or in an unknown state. Treat the entity as untrusted. */
  ok: boolean;
  error?: string;
  level?: string;
  withdrawn: boolean;
  /** Whether the identity is still in use (identityState). */
  state: IdentityState;
  /** issuer DID to its newest live tier (0 to 4) */
  trustTier: Record<string, number>;
  /** claim of the newest live custom:securemyagent:security_posture */
  securityPosture: Record<string, any> | null;
  /** live custom:clawgrc:violation */
  violations: { issuer: string; severity: string; policy: string; observed_at: string; sha256: string }[];
  /** verified revocations of the accepted attestations */
  revocations: { sha256: string; claim_type: string; issuer: string; reason?: string; at: string }[];
}
/** @internal */
export type FetchJson = (url: string) => Promise<any>;

const MAX_HOPS = 16;

/** Asks a registry for the state of `eid` and follows its rotations: withdrawing or recovering the newest key ends the old ones too. Never throws. */
export async function identityState(eid: string, o: { registry?: string; fetchJson?: FetchJson } = {}): Promise<IdentityState> {
  const base = (o.registry ?? "https://openentity.org").replace(/\/+$/, ""), get = o.fetchJson ?? registryJson;
  const unknown = (error: string): IdentityState => ({ state: "unknown", error });
  let at = normalizeEid(eid);
  for (let hop = 0; hop < MAX_HOPS; hop++) {
    const odd = notPlain(at);
    if (odd) return unknown(`${at}: ${odd}`);
    let e: any;
    try { e = await get(`${base}/v1/entities/${inPath(at)}`); } catch (x) {
      // Only the registry's own word counts. Any web server answers 404, so a wrong address must not read as "never withdrawn".
      if (hop === 0 && (x as OpenEntityError)?.status === 404 && (x as OpenEntityError).code === "entity_not_found") return { state: "unlisted" };
      return unknown((x as Error)?.message ?? "the registry could not be read");
    }
    const moved = hop ? { successor: at } : {};
    if (typeof e?.eid !== "string" || !sameEid(normalizeEid(e.eid), at)) return unknown(`the registry answered for ${e?.eid}`);
    if (e?.withdrawn === true) return { state: "withdrawn", ...(typeof e.withdrawn_at === "string" ? { since: e.withdrawn_at } : {}), ...moved };
    const next = e?.lineage?.successor;
    if (e?.withdrawn !== false || next === undefined) return unknown("the registry does not say whether this identity is in use");
    if (next === null) return { state: "active", ...moved };
    const link = e.lineage.successor_link, since = link?.link?.created;
    if (typeof next !== "string" || typeof link?.basis !== "string") return unknown("the registry does not say how this identity was replaced");
    if (link.basis === "recovery") return { state: "recovered", ...(typeof since === "string" ? { since } : {}), successor: next };
    at = normalizeEid(next);
  }
  return unknown(`more than ${MAX_HOPS} rotations`);
}
/** @internal */
export const trustCache = new Map<string, { at: number; report: TrustReport }>();
export const clearTrustCache = () => trustCache.clear();

/** did:web through /.well-known/did.json (or <path>/did.json): any Ed25519 key of the document verifies; everything else offline. */
export function didWebResolver(fetchJson: FetchJson = registryJson): Resolver {
  return async (did) => (did.startsWith("did:web:") ? { ed25519: [...ed25519Methods(did, await fetchJson(didWebUrl(did))).values()] } : defaultResolver(did));
}

/**
 * One TrustReport from `GET /v1/entities/{eid}` and `/attestations` only. Every attestation and revocation from the accepted
 * issuers is verified locally against the issuer's key; any failure returns an untrusted report. Cached for 5 minutes.
 */
export async function trust(eid: string, o: { registry?: string; now?: Date; fetchJson?: FetchJson; resolver?: Resolver } = {}): Promise<TrustReport> {
  const registry = (o.registry ?? "https://openentity.org").replace(/\/+$/, "");
  const key = `${registry} ${eid}`, hit = trustCache.get(key);
  if (hit && Date.now() - hit.at < TRUST_CACHE_MS) return hit.report;
  try {
    const report = await readTrust(eid, registry, (o.now ?? new Date()).getTime(), o.fetchJson ?? registryJson, o.resolver ?? didWebResolver(o.fetchJson));
    if (report.state.state !== "unknown") trustCache.set(key, { at: Date.now(), report }); // the next call asks again
    return report;
  } catch (e) { // fail closed on anything: network, registry, schema, signature
    return { eid, ok: false, error: (e as Error).message, withdrawn: false, state: { state: "unknown", error: (e as Error).message }, trustTier: {}, securityPosture: null, violations: [], revocations: [] };
  }
}

/** @internal */
export async function readTrust(eid: string, base: string, now: number, get: FetchJson, resolver: Resolver): Promise<TrustReport> {
  if (!eid.startsWith("did:")) throw new OpenEntityError("invalid_input", "eid must be a DID");
  const url = `${base}/v1/entities/${inPath(normalizeEid(eid))}`, ent = await get(url);
  if (ent.eid !== eid) throw new OpenEntityError("verification_failed", `registry answered for ${ent.eid}`);
  const rows: any[] = (await get(`${url}/attestations`)).attestations;
  // The entity just read is the first hop; only a replaced identity costs more reads.
  const state = await identityState(eid, { registry: base, fetchJson: async (u) => (u === url ? ent : get(u)) }), ended = endedText(state);
  const report: TrustReport = { eid, ok: !ended, ...(ended ? { error: ended } : {}), level: ent.level, withdrawn: state.state === "withdrawn", state, trustTier: {}, securityPosture: null, violations: [], revocations: [] };
  for (const r of [...rows].sort((x, y) => (y.attestation.created > x.attestation.created ? 1 : -1))) {
    const a = r.attestation, ct: string = a.claim_type;
    if (!(ACCEPT[ct] ?? []).some((i) => i.toLowerCase() === String(a.issuer).toLowerCase())) continue;
    if (r.inherited_from && ct !== VIOLATION) continue; // a rotation does not carry positive claims; a strike follows the entity
    const sha: string = r.sha256;
    if (a.subject !== (r.inherited_from ?? eid) || (await sha256Hex(canonicalize(a))) !== sha) throw new OpenEntityError("verification_failed", `attestation ${sha} does not match what the registry served`);
    const v = await verifyObject(a, resolver);
    if (!v.ok || v.signer !== a.issuer) throw new OpenEntityError("verification_failed", `attestation ${sha}: ${v.error ?? `signed by ${v.signer}`}`);
    const rv = r.revocation;
    if (rv) {
      const rvv = await verifyObject(rv, resolver);
      if (!rvv.ok || rvv.signer !== a.issuer || rv.attestation_sha256 !== sha) throw new OpenEntityError("verification_failed", `revocation of ${sha}: ${rvv.error ?? `signed by ${rvv.signer}`}`);
      report.revocations.push({ sha256: sha, claim_type: ct, issuer: a.issuer, reason: rv.reason, at: rv.created });
    } else if (r.revoked_at) throw new OpenEntityError("verification_failed", `registry reports a revocation of ${sha} it does not carry`);
    if (rv || Date.parse(a.expires) <= now) continue;
    const c = a.claim;
    if (ct === TIER) report.trustTier[a.issuer] ??= c.tier;
    else if (ct === POSTURE) report.securityPosture ??= c;
    else report.violations.push({ issuer: a.issuer, severity: c.severity, policy: c.policy, observed_at: c.observed_at, sha256: sha });
  }
  return report;
}

