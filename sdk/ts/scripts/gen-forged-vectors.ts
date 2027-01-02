// Writes test-vectors/forged-1: valid signatures, some by a key that is not the one the object names. Run: tsx scripts/gen-forged-vectors.ts
import * as o from "../src/index.ts";
import { writeFileSync } from "node:fs";
const seed = (n: number) => o.keyPairFromSeed(Uint8Array.from({ length: 32 }, (_, i) => n + i));
const entity = await seed(0x01), second = await seed(0x21), T = "2026-10-25T00:00:00Z", X = "2027-10-25T00:00:00Z", S = "openentity/1.0", N = "ForgedVectorsNonce111111";
const sign = (x: object, by: o.KeyPair) => o.signObject(x, by, T);
const att = { spec: S, type: "Attestation", issuer: entity.did, subject: entity.did, claim_type: "capability", claim: { capability: "code-review", evidence_ref: "x" }, created: T, expires: X };
const link = (proofs: o.Proof[], basis = "rotation") => ({ spec: S, type: "ContinuityLink", previous: entity.did, successor: second.did, basis, created: T, nonce: N, proofs });
const bare = (basis: string) => { const { proofs: _, ...b } = link([], basis); return b; };
const p = (by: o.KeyPair, basis = "rotation") => o.signProof(bare(basis), by, T);
const decl = o.buildDeclaration({ eid: entity.did, name: "Forged" } as any);
const doc = o.buildDocument({ kp: entity, name: "Forged", description: "Test vector.", created: T });
const cases = [
  { name: "an attestation by its issuer", ok: true, object: await sign(att, entity) },
  { name: "an attestation in somebody else's name", ok: false, object: await sign(att, second) },
  { name: "an attestation in the name of a did:web", ok: false, object: await sign({ ...att, issuer: "did:web:securemyagent.ai" }, second) },
  { name: "the same with an extra eid that names the signer", ok: false, object: await sign({ ...att, eid: second.did }, second) },
  { name: "an attestation by its issuer with an extra eid that names another identity", ok: true, signer: second.did, object: await sign({ ...att, issuer: second.did, eid: entity.did }, second) },
  { name: "a presentation in somebody else's name", ok: false, object: await sign({ spec: S, type: "Presentation", eid: entity.did, audience: "https://b.example", nonce: N, created: T }, second) },
  { name: "a revocation in somebody else's name", ok: false, object: await sign({ spec: S, type: "Revocation", issuer: entity.did, attestation_sha256: "0".repeat(64), created: T }, second) },
  { name: "a dispute in somebody else's name", ok: false, object: await sign({ spec: S, type: "Dispute", issuer: entity.did, subject: second.did, reason: "inaccurate", statement: "x", created: T, nonce: N }, second) },
  { name: "a redaction in somebody else's name", ok: false, object: await sign({ spec: S, type: "Redaction", eid: entity.did, seq: 2, entry_sha256: "0".repeat(64), created: T, nonce: N }, second) },
  { name: "a declaration in somebody else's name", ok: false, object: await sign({ ...decl, created: T }, second) },
  { name: "a document by its entity", ok: true, object: await sign(doc, entity) },
  { name: "a document in somebody else's name", ok: false, object: await sign(doc, second) },
  { name: "the same with type null", ok: false, object: await sign({ ...doc, type: null }, second) },
  { name: "the same with an empty type", ok: false, object: await sign({ ...doc, type: "" }, second) },
  { name: "a rotation signed by both keys", ok: true, signer: second.did, object: link([await p(entity), await p(second)]) },
  { name: "a recovery by the successor alone: the signature is its own, and the registry has to know it", ok: true, unproven: true, signer: second.did, object: link([await p(second, "recovery")], "recovery") },
  { name: "a rotation without the previous key", ok: false, object: link([await p(second), await p(second)]) },
  { name: "a rotation without the successor", ok: false, object: link([await p(entity), await p(entity)]) },
  { name: "a rotation by a stranger only", ok: false, object: { ...bare("rotation"), previous: entity.did, successor: "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK", proofs: [await o.signProof({ ...bare("rotation"), successor: "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK" }, second, T)] } },
];
for (const c of cases) { const t = (c.object as any).type || "EntityDocument", v = o.validate(t, c.object); if (!v.ok) console.log(c.name, v.errors); }
writeFileSync(new URL("../../../test-vectors/forged-1/cases.json", import.meta.url), JSON.stringify({ description: "Signed objects whose signatures are all valid. `ok` says whether verifyObject must accept them: the signer must be the identity the object names. `signer` is the DID it must report where the object carries two. `unproven`: `openentity verify` and POST /verify must still refuse it. Keys: `entity` and `second` of ../keys.json.", cases }, null, 2) + "\n");
