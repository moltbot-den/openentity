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

/**
 * Throws 403 `withdrawn` or `recovered` for a key that no longer speaks for its identity. Both are final, so they are remembered and
 * never asked again. With no clear answer: 503 with Retry-After, unless this EID was seen active within FRESH seconds.
 */
export async function requireCurrent(d: Deps, did: string): Promise<void> {
  const seen = await d.db.first<{ state: State; checked_at: number }>("SELECT state, checked_at FROM identity_state WHERE did = $1", [did]);
  if (seen && seen.state !== "active") fail(403, seen.state, GONE[seen.state]);
  let why = "unclear answer";
  const state = await ask(d, did).catch((e: Error) => { why = e.name; return null; });
  if (!state) {
    const fresh = !!seen && now() - Number(seen.checked_at) < FRESH;
    console.warn(JSON.stringify({ identity: "registry state not read", why, allowed: fresh }));
    if (!fresh) fail(503, "registry_unreachable", "the registry could not say whether this identity is still valid; try again shortly", { retry_after: 30 });
    return;
  }
  // A final state is never overwritten, whatever a slower read says later.
  await d.db.run(
    "INSERT INTO identity_state (did, state, checked_at) VALUES ($1, $2, $3) ON CONFLICT (did) DO UPDATE SET state = excluded.state, checked_at = excluded.checked_at WHERE identity_state.state = 'active'",
    [did, state, now()]);
  if (state !== "active") fail(403, state, GONE[state]);
}
