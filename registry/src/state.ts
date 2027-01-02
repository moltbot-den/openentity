import { identityState, type IdentityState, OpenEntityError } from "./sdk.ts";
import type { Db } from "./db.ts";

/** The stored spelling of an EID: a wallet address is one identity in any case, and a second spelling must not read as "not listed". */
export async function storedEid(db: Db, eid: string): Promise<string> {
  if (!eid.startsWith("did:pkh:") || (await db.first("SELECT 1 FROM entities WHERE eid = $1", [eid]))) return eid;
  // ponytail: a scan, and only for a wallet spelled differently or not listed; an index on lower(eid) if the table grows large.
  return (await db.first<{ eid: string }>("SELECT eid FROM entities WHERE lower(eid) = lower($1) LIMIT 1", [eid]))?.eid ?? eid;
}

/** Whether an identity is still in use: the SDK's own identityState, reading this database in place of the API. */
export const stateOf = (db: Db, eid: string): Promise<IdentityState> => identityState(eid, {
  fetchJson: async (url) => {
    const at = await storedEid(db, decodeURIComponent(url.split("/v1/entities/")[1]));
    const e = await db.first<{ withdrawn_at: string | null; successor_eid: string | null }>("SELECT withdrawn_at, successor_eid FROM entities WHERE eid = $1", [at]);
    if (!e) throw new OpenEntityError("entity_not_found", "not listed", 404);
    const l = e.successor_eid && (await db.first<{ basis: string; json: string }>("SELECT basis, json FROM continuity_links WHERE previous = $1 AND successor = $2", [at, e.successor_eid]));
    return { eid: at, withdrawn: !!e.withdrawn_at, withdrawn_at: e.withdrawn_at, lineage: { successor: e.successor_eid, successor_link: l ? { basis: l.basis, link: JSON.parse(l.json) } : null } };
  },
});
