import { describe, expect, it } from "vitest";
import * as oe from "../src/index.ts";
import * as node from "../src/node.ts";

// The public surface. Changing it on purpose means editing this list in the same PR; a stray export or a rename fails here.
const SNAPSHOT = [
  "A2A_EXTENSION_URI CLIENTS DECLARATION_SHA256 DECLARATION_TEXT DECLARATION_VERSION DEFAULT_REGISTRY DISPUTE_REASONS",
  "HttpSigError OpenEntityError Owner RAILS SPEC a2aExtension addReceiptEip712Proof adopt agentCard approvalDigest base58btcDecode base58btcEncode",
  "buildDeclaration buildDidDocument buildDocument buildOpenEntityJson buildPresentation buildRotation canonicalize cartDigest",
  "cartError checkStamp checkTimestamp checkpointBody clearTrustCache consistencyProof didKeyFromPublicKey didWebResolver",
  "dispute eip712Digest find generateKeyPair hashData httpSigBase inclusionProof keyPairFromJwk keyPairFromSeed leafHash logLeaf",
  "mandateCovers mandateDigest merkleRoot mintStamp nodeHash normalizeEid noteVkey nowSeconds ownDocument ownRecordHead pair pairSas parseJson",
  "payloadDigest present publicKeyFromDidKey randomNonce receiptEip712Digest receiptError record recordEntryHash recoverEip712 rotate sha256",
  "sha256Hex signAttestation signNote signObject signProof signReceipt signRequest signRevocation successorDocument trust",
  "validate verificationMethodId verifyAgentForCheckout verifyApproval verifyConsistency verifyInclusion verifyKeyLog",
  "verifyMandate verifyNote verifyObject verifyPresentation verifyProof verifyQuorum verifyReceipt verifyReceiptChain verifyRequest verifyResponse verifyWag wagEntity wagExchange wagToken withdraw",
].join(" ");

describe("public API", () => {
  it("exports exactly the documented names", () => {
    expect(Object.keys(oe).sort().join(" ")).toBe(SNAPSHOT);
  });
  it("@openentity/sdk/node exports", () => {
    expect(Object.keys(node).sort().join(" ")).toBe("Identity identityFile");
  });
});

describe("errors", () => {
  const stub = (status: number, body: unknown) => {
    globalThis.fetch = (async () => new Response(typeof body === "string" ? body : JSON.stringify(body), { status })) as typeof fetch;
  };
  it("a registry refusal carries the registry code and status", async () => {
    const real = globalThis.fetch;
    try {
      stub(409, { error: "entity_exists", message: "x" });
      const kp = await oe.generateKeyPair();
      const e = await oe.adopt(kp, { name: "n", registry: "https://r.example" }).catch((x) => x);
      expect(e).toBeInstanceOf(oe.OpenEntityError);
      expect(e).toBeInstanceOf(Error);
      expect([e.code, e.status]).toEqual(["entity_exists", 409]);
      stub(502, "<html>bad gateway</html>");
      expect((await oe.find({ registry: "https://r.example" }).catch((x) => x)).code).toBe("registry_error");
    } finally {
      globalThis.fetch = real;
    }
  });
  it("local failures are invalid_input; HttpSigError is an OpenEntityError", async () => {
    const kp = await oe.generateKeyPair();
    const e = await oe.dispute(kp, { subject: "did:key:z", reason: "nope" as never, statement: "s" }).catch((x) => x);
    expect(e).toBeInstanceOf(oe.OpenEntityError);
    expect(e.code).toBe("invalid_input");
    expect(new oe.HttpSigError("bad_signature")).toBeInstanceOf(oe.OpenEntityError);
  });
});

describe("registry client", () => {
  it("record() chains from the last entry this key signed, redacted or not, and signs nothing on a head the registry made up", async () => {
    const kp = await oe.generateKeyPair(), other = await oe.generateKeyPair(), at = oe.nowSeconds();
    const entry = (k: oe.KeyPair, seq: number) => oe.signObject({ spec: oe.SPEC, type: "RecordEntry", eid: kp.did, seq, prev: "cd".repeat(32), kind: "stance", at, payload: {} }, k, at);
    const last = await entry(kp, 7), hash = await oe.recordEntryHash(last);
    const redaction = await oe.signObject({ spec: oe.SPEC, type: "Redaction", eid: kp.did, seq: 7, entry_sha256: hash, created: at, nonce: oe.randomNonce() }, kp);
    let served: any, posts: any[] = [];
    const real = globalThis.fetch;
    globalThis.fetch = (async (url: string, init?: RequestInit) => {
      const u = new URL(url);
      if (init?.method === "POST") posts.push(JSON.parse(init.body as string));
      // The head is on a later page than the first, as in a record of more than one page.
      const page = { head: served.head, entries: u.searchParams.get("after") === "6" ? served.entries : [] };
      return new Response(JSON.stringify(u.pathname === "/v1/spec" ? { stamp_bits: 4 } : u.pathname.endsWith("/record") && !init?.method ? page : { ok: true }));
    }) as typeof fetch;
    const go = () => oe.record(kp, [["stance", { a: 1 }], ["stance", { a: 2 }]], { registry: "https://r.example" });
    try {
      for (const e of [last, { seq: 7, prev: "cd".repeat(32), redacted: true, hash, redaction }]) {
        served = { head: { seq: 7, hash }, entries: [e] };
        posts = [];
        const r = await go(), [a, b] = posts[0].entries;
        expect([r.accepted, a.seq, a.prev, b.seq]).toEqual([2, 8, hash, 9]);
        expect(b.prev).toBe(await oe.sha256Hex(oe.canonicalize(a)));
      }
      posts = [];
      const foreign = await entry(other, 7), fake = "ab".repeat(32);
      for (const bad of [{ head: { seq: 7, hash: fake }, entries: [last] }, { head: { seq: 7, hash }, entries: [] }, { head: { seq: 7, hash: await oe.recordEntryHash(foreign) }, entries: [foreign] },
        { head: { seq: 7, hash: fake }, entries: [{ seq: 7, redacted: true, hash: fake }] }, { head: { seq: 7, hash: fake }, entries: [{ seq: 7, redacted: true, hash: fake, redaction }] }]) {
        served = bad;
        await expect(go()).rejects.toThrow(/nothing was signed/);
      }
      expect(posts).toEqual([]);
    } finally {
      globalThis.fetch = real;
    }
  });
});
