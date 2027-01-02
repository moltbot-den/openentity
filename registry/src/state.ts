import type { Db } from "./db.ts";

/**
 * Whether an identity is still in use, as the SDK's identityState reads it from outside: rotations are followed, and withdrawing or recovering
 * the newest key ends the old ones too. Null when this registry does not list it.
 */
export async function stateOf(db: Db, eid: string): Promise<{ state: "active" | "withdrawn" | "recovered" | "unknown"; since?: string; successor?: string } | null> {
  let at = eid;
  for (let hop = 0; hop < 64; hop++) {
    const e = await db.first<{ withdrawn_at: string | null; successor_eid: string | null }>("SELECT withdrawn_at, successor_eid FROM entities WHERE eid = $1", [at]);
    if (!e) return hop ? { state: "unknown" } : null;
    const moved = at === eid ? {} : { successor: at };
    if (e.withdrawn_at) return { state: "withdrawn", since: e.withdrawn_at, ...moved };
    if (!e.successor_eid) return { state: "active", ...moved };
    const l = await db.first<{ basis: string; json: string }>("SELECT basis, json FROM continuity_links WHERE previous = $1 AND successor = $2", [at, e.successor_eid]);
    if (!l) return { state: "unknown" }; // replaced, and not recorded how: never a yes
    if (l.basis === "recovery") return { state: "recovered", since: JSON.parse(l.json).created, successor: e.successor_eid };
    at = e.successor_eid;
  }
  return { state: "unknown" };
}
