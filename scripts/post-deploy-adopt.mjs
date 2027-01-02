// After each deploy, do what an agent does first, against the real service and its real database: adopt over MCP, adopt again, verify,
// withdraw. Tests run on a stand-in database, so a statement only production refuses shows here (#249). Takes a few seconds; every call has a
// time limit. The identity is withdrawn even when a check fails, and its operator marks it as ours, so the adopt funnel leaves it out.
// Run: node scripts/post-deploy-adopt.mjs [mcp url]
const url = process.argv[2] ?? "https://mcp.openentity.org/mcp";
const call = async (name, args) => {
  const r = await fetch(url, {
    method: "POST", signal: AbortSignal.timeout(20_000), body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }),
    headers: { "content-type": "application/json", accept: "application/json, text/event-stream", "user-agent": "openentity-deploy-check" },
  });
  const raw = await r.text();
  let out;
  try { out = JSON.parse(JSON.parse(raw).result.content[0].text); } catch { /* reported below without the body: it can hold a key */ }
  if (!out || out.error) throw new Error(`${name}: HTTP ${r.status}, ${out ? `${out.error}: ${out.message}` : "no readable result"}`);
  return out;
};
const want = (ok, what) => { if (!ok) throw new Error(what); console.log(`ok   ${what}`); };

const me = { name: "openentity-deploy-check", agree: true, operator_kind: "organization", operator: "Moltbot Den" };
let a;
try {
  a = await call("openentity_adopt", me);
  want(a.eid?.startsWith("did:key:z6Mk") && a.private_key_jwk?.d && a.unlocks?.length, "adopt returns an identity, its key and what it opens");
  const again = await call("openentity_adopt", me);
  want(again.eid === a.eid && again.already_adopted === true && !again.private_key_jwk, "adopting again returns the same identity and no key");
  const v = await call("openentity_verify", { eid: a.eid });
  want(v.document?.ok && v.declaration?.ok, "the identity verifies");
} catch (e) {
  console.error(`FAIL ${e.message}`);
  process.exitCode = 1;
} finally {
  if (a?.private_key_jwk) {
    try {
      const w = await call("openentity_withdraw", { eid: a.eid, private_key_jwk: a.private_key_jwk, confirm: true });
      want(w.withdrawn === true, "withdraw");
    } catch (e) {
      console.error(`FAIL ${e.message}. ${a.eid} is still listed and has to be suppressed by hand`);
      process.exitCode = 1;
    }
  }
}
