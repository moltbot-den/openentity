// Whether the key that signed a request still speaks for its identity. Withdrawal and recovery exist for stolen keys, so after either
// one the old key gets nothing new here: no sign-in grant, no product keys, no pairing. The registry is the only place that knows.
import type { Deps } from "./app.ts";
import { now } from "./db.ts";
import { fail } from "./http.ts";

const REGISTRY = "https://openentity.org", DEADLINE_MS = 4000, MAX_HOPS = 16;
/** How long an "active" answer stands in for a registry that cannot be read. Minutes: a thief who can break the read gains no more than this. */
export const FRESH = 600;

const GONE = {
  withdrawn: "this identity was withdrawn, so its key gets nothing more; adopt a new identity",
  recovered: "this identity was recovered to a new key, so the old key gets nothing more; use the new one",
};
type State = "active" | keyof typeof GONE;

/**
 * Asks the registry, following rotations to the newest key: withdrawing with the new key ends the old one too, and so does a recovery
 * anywhere after it. A rotation alone does not: products still know the agent by its old DID, and a thief who rotates first would
 * lock the owner out. An EID the registry does not list is active: no withdrawal can exist for it. Null means no clear answer.
 */
async function ask(d: Deps, did: string): Promise<State | null> {
  const signal = AbortSignal.timeout(DEADLINE_MS);
  let eid = did;
  for (let hop = 0; hop < MAX_HOPS; hop++) {
    const r = await (d.fetch ?? fetch)(`${REGISTRY}/v1/entities/${eid}`, { headers: { accept: "application/json" }, redirect: "error", signal });
    if (r.status === 404 && hop === 0) return "active";
    if (!r.ok) return null;
    const e = await r.json() as { withdrawn?: unknown; lineage?: { successor?: unknown; successor_link?: { basis?: unknown } | null } };
    if (e.withdrawn === true) return "withdrawn";
    if (e.withdrawn !== false || !e.lineage) return null;
    const next = e.lineage.successor;
    if (next === null) return "active";
    const basis = e.lineage.successor_link?.basis;
    if (typeof next !== "string" || typeof basis !== "string") return null;
    if (basis === "recovery") return "recovered";
    eid = next;
  }
  return null;
}

/** What the service remembers: an answer that is not "active" is final. */
const remembered = (d: Deps, did: string) => d.db.first<{ state: State; checked_at: number }>("SELECT state, checked_at FROM identity_state WHERE did = $1", [did]);

/** Asks the registry and remembers a clear answer. A final state is never overwritten, whatever a slower read says later. */
async function check(d: Deps, did: string): Promise<State | null> {
  let why = "unclear answer";
  const state = await ask(d, did).catch((e: Error) => { why = e.name; return null; });
  if (!state) console.warn(JSON.stringify({ identity: "registry state not read", why }));
  else await d.db.run(
    "INSERT INTO identity_state (did, state, checked_at) VALUES ($1, $2, $3) ON CONFLICT (did) DO UPDATE SET state = excluded.state, checked_at = excluded.checked_at WHERE identity_state.state = 'active'",
    [did, state, now()]);
  return state;
}

/**
 * Throws 403 `withdrawn` or `recovered` for a key that no longer speaks for its identity. Both are final, so they are remembered and
 * never asked again. With no clear answer: 503 with Retry-After, unless this EID was seen active within FRESH seconds.
 */
export async function requireCurrent(d: Deps, did: string): Promise<void> {
  const seen = await remembered(d, did);
  if (seen && seen.state !== "active") fail(403, seen.state, GONE[seen.state]);
  const state = await check(d, did);
  if (!state && !(seen && now() - Number(seen.checked_at) < FRESH)) {
    fail(503, "registry_unreachable", "the registry could not say whether this identity is still valid; try again shortly", { retry_after: 30 });
  }
  if (state && state !== "active") fail(403, state, GONE[state]);
}

/** `withdrawn` or `recovered` when this identity is known to have ended, else null. Reads only what is remembered. */
export async function ended(d: Deps, did: string): Promise<keyof typeof GONE | null> {
  const s = (await remembered(d, did))?.state;
  return !s || s === "active" ? null : s;
}
/** The same, asking the registry when the answer is not final yet. Null also when the registry gives no clear answer. */
export async function endedNow(d: Deps, did: string): Promise<keyof typeof GONE | null> {
  const s = (await ended(d, did)) ?? (await check(d, did));
  return !s || s === "active" ? null : s;
}
/** Throws 403 for an identity known to have ended. */
export async function refuseEnded(d: Deps, did: string): Promise<void> {
  const s = await ended(d, did);
  if (s) fail(403, s, GONE[s]);
}

/** A paired agent's identity is asked about again after this many seconds; a removed agent's too, for a day after the removal. */
export const RECHECK = 300, AFTER_REMOVAL = 86_400;
// ponytail: 20 agents a tick, so 100 paired agents stay inside RECHECK with a tick a minute; raise it, or read the registry's log, past that.
const PER_TICK = 20;
/**
 * The scheduled half: products hold keys for up to 30 days and never ask the registry themselves, so a paired agent whose identity has ended is
 * paused, which the signed feed (GET /v1/paused) carries to every product within 30 seconds. Nothing lifts it: resume refuses an ended
 * identity and so does pairing. An agent removed in the last day counts too: the key a product gave it directly outlives the removal. Picked at
 * random among the due ones, so a few that cannot be read never hold up the others.
 */
export async function stopEnded(d: Deps, pause: (did: string) => Promise<unknown>): Promise<void> {
  const t = now(), due = await d.db.all<{ did: string }>(
    `SELECT a.did FROM agents a LEFT JOIN identity_state s ON s.did = a.did
      WHERE (a.state <> 'unlinked' OR a.unlinked_at > $2) AND (s.did IS NULL OR (s.state = 'active' AND s.checked_at < $1)) ORDER BY random() LIMIT ${PER_TICK}`, [t - RECHECK, t - AFTER_REMOVAL]);
  await Promise.all(due.map((a) => check(d, a.did)));
  const found = await d.db.all<{ did: string }>(
    `SELECT a.did FROM agents a JOIN identity_state s ON s.did = a.did WHERE s.state <> 'active' AND (a.state = 'active' OR (a.state = 'unlinked'
      AND COALESCE((SELECT pc.state FROM pause_changes pc WHERE pc.agent_did = a.did ORDER BY pc.id DESC LIMIT 1), 'active') <> 'paused'))`);
  for (const a of found) await pause(a.did).catch((e) => console.error(`pausing ${a.did}, whose identity ended, failed`, e));
}
