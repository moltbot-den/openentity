// Generates test-vectors/wag-1/vectors.json for spec/wag-profile.md from a PUBLISHED THROWAWAY P-256 issuer key (the SHA-256 of a fixed string)
// and the Ed25519 `entity` and `second` keys of test-vectors/keys.json. Never use these keys for anything real. Run: pnpm --filter @openentity/sdk gen:vectors
// Signing lives here only. Expected results are written by hand below, not computed by the verifiers they test.
import { p256 } from "@noble/curves/nist.js";
import { sha256 as nobleSha256 } from "@noble/hashes/sha2.js";
import { readFileSync } from "node:fs";
import { keyPairFromSeed, signObject } from "../src/index.ts";

const sha = (d: string | Uint8Array) => nobleSha256(typeof d === "string" ? new TextEncoder().encode(d) : d);
const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const unhex = (h: string) => Uint8Array.from(h.match(/../g)!.map((x) => parseInt(x, 16)));
const b64url = (b: Uint8Array | string) => Buffer.from(b).toString("base64url");
const OEIS = JSON.parse(readFileSync(new URL("../../../test-vectors/keys.json", import.meta.url), "utf8"));
const BASE_DOC = JSON.parse(readFileSync(new URL("../../../test-vectors/entity-document.json", import.meta.url), "utf8")).object;

const WARNING = "PUBLISHED THROWAWAY KEYS FOR TEST VECTORS ONLY. The issuer secret is the SHA-256 of the string below and is published in this file; the entity keys are those of test-vectors/keys.json. Anyone can sign with them. Never use them for anything real.";
const NOW = 1797033600; // 2026-12-12T00:00:00Z
const ISS = "https://issuer.example/wag";
const SUB = "wimse://issuer.example/agent/vector-1";
const AUD = "https://as.example";
const TOKEN = "https://as.example/oauth/token";

const SEED_TEXT = "openentity wag-1 vector issuer";
const SECRET = sha(SEED_TEXT);
const publicJwk = (secret: Uint8Array, extra: object = {}) => {
  const p = p256.getPublicKey(secret, false);
  const x = b64url(p.slice(1, 33)), y = b64url(p.slice(33));
  const kid = b64url(sha(`{"crv":"P-256","kty":"EC","x":"${x}","y":"${y}"}`)); // RFC 7638 thumbprint
  return { kty: "EC", crv: "P-256", x, y, kid, use: "sig", alg: "ES256", ...extra };
};
const JWK = publicJwk(SECRET);
const OTHER_SECRET = sha("openentity wag-1 vector other issuer key");
const KID = JWK.kid;

type Obj = Record<string, unknown>;
const claims = (o: Obj = {}): Obj => ({ iss: ISS, sub: SUB, aud: AUD, iat: NOW - 30, exp: NOW + 270, jti: "jti-0001", ...o });
const without = (o: Obj, ...k: string[]) => Object.fromEntries(Object.entries(o).filter(([n]) => !k.includes(n)));
const header = (o: Obj = {}): Obj => ({ alg: "ES256", typ: "oauth-wag+jwt", kid: KID, ...o });

interface Spec { header?: Obj; payload?: Obj; headerText?: string; payloadText?: string; secret?: Uint8Array; highS?: boolean; sig?: Uint8Array | string; sigFn?: (sig: Uint8Array) => Uint8Array | string; tamper?: Obj }
function jws(s: Spec = {}): string {
  const h = b64url(s.headerText ?? JSON.stringify(s.header ?? header()));
  const p = b64url(s.payloadText ?? JSON.stringify(s.payload ?? claims()));
  let sig = p256.sign(new TextEncoder().encode(`${h}.${p}`), s.secret ?? SECRET, { prehash: true, lowS: !s.highS, format: "compact" });
  if (s.highS) { // s' = n - s: the same signature, the other half of the range; ES256 does not require low-s
    const n = p256.Point.Fn.ORDER, v = BigInt("0x" + hex(sig.slice(32)));
    if (v <= n >> 1n) sig = Uint8Array.from([...sig.slice(0, 32), ...unhex((n - v).toString(16).padStart(64, "0"))]);
  }
  const out = s.sigFn ? s.sigFn(sig) : (s.sig ?? sig);
  const sigText = typeof out === "string" ? out : b64url(out);
  return s.tamper ? `${h}.${b64url(JSON.stringify(s.tamper))}.${sigText}` : `${h}.${p}.${sigText}`;
}

export async function buildWagVectors(): Promise<Record<string, object>> {
  const keys = [JWK, publicJwk(OTHER_SECRET, { kid: "other-key" })];
  const context = { issuer: ISS, audience: AUD, now: NOW, keys };

  // ---------------------------------------------------------------- verifyWag
  type C = { name: string; description: string; grant: unknown; context?: Obj; expect: Obj };
  const ok = (name: string, description: string, grant: string, c: Obj, h: Obj = header(), ctx?: Obj): C =>
    ({ name, description, grant, ...(ctx ? { context: ctx } : {}), expect: { ok: true, claims: c, header: h } });
  const no = (name: string, description: string, grant: unknown, error: string, ctx?: Obj): C =>
    ({ name, description, grant, ...(ctx ? { context: ctx } : {}), expect: { ok: false, error } });
  const missing = (field: string, c: Obj) => no(`missing-${field}`, `The grant has no usable ${field}.`, jws({ payload: c }), "missing_claim");

  const cases: C[] = [
    ok("valid-string-aud", "aud is one string equal to the server.", jws(), claims()),
    ok("valid-array-aud", "aud is an array and every value is the server.", jws({ payload: claims({ aud: [AUD, AUD] }) }), claims({ aud: [AUD, AUD] })),
    ok("valid-extra-audience", "aud is the token endpoint, which the caller lists in audiences.", jws({ payload: claims({ aud: TOKEN }) }), claims({ aud: TOKEN }), header(), { audiences: [TOKEN] }),
    ok("valid-array-aud-both", "aud names the server and its token endpoint; both are accepted.", jws({ payload: claims({ aud: [AUD, TOKEN] }) }), claims({ aud: [AUD, TOKEN] }), header(), { audiences: [TOKEN] }),
    ok("valid-high-s", "The signature has a high s value. ES256 does not require low-s, so it verifies.", jws({ highS: true }), claims()),
    ok("valid-extra-claims", "The entity claim and a claim nobody knows pass through unread.", jws({ payload: claims({ entity: OEIS.entity.eid, scope: "read" }) }), claims({ entity: OEIS.entity.eid, scope: "read" })),
    ok("valid-header-extras", "A header jwk and jku are ignored: the key still comes from the supplied set.", jws({ header: header({ jku: "https://attacker.example/jwks", jwk: publicJwk(OTHER_SECRET) }) }), claims(), header({ jku: "https://attacker.example/jwks", jwk: publicJwk(OTHER_SECRET) })),
    ok("valid-just-inside-skew-exp", "exp is 59 seconds in the past: inside the 60 second skew.", jws({ payload: claims({ iat: NOW - 359, exp: NOW - 59 }) }), claims({ iat: NOW - 359, exp: NOW - 59 })),
    ok("valid-just-inside-skew-iat", "iat is 60 seconds in the future: at the skew, not beyond it.", jws({ payload: claims({ iat: NOW + 60, exp: NOW + 360 }) }), claims({ iat: NOW + 60, exp: NOW + 360 })),
    ok("valid-max-lifetime-exact", "exp - iat is exactly 600.", jws({ payload: claims({ iat: NOW - 30, exp: NOW + 570 }) }), claims({ iat: NOW - 30, exp: NOW + 570 })),
    ok("valid-longer-limit", "exp - iat is 700 and the caller allows 700.", jws({ payload: claims({ iat: NOW - 30, exp: NOW + 670 }) }), claims({ iat: NOW - 30, exp: NOW + 670 }), header(), { maxLifetime: 700 }),

    ok("valid-nbf-past", "nbf is in the past.", jws({ payload: claims({ nbf: NOW - 30 }) }), claims({ nbf: NOW - 30 })),
    ok("valid-nbf-inside-skew", "nbf is 60 seconds in the future: at the skew, not beyond it.", jws({ payload: claims({ nbf: NOW + 60 }) }), claims({ nbf: NOW + 60 })),
    no("not-yet-valid-nbf", "nbf is 61 seconds in the future while iat is in the past.", jws({ payload: claims({ nbf: NOW + 61 }) }), "not_yet_valid"),
    no("missing-nbf-string", "nbf is present and is a string.", jws({ payload: claims({ nbf: String(NOW) }) }), "missing_claim"),
    no("missing-nbf-boolean", "nbf is true.", jws({ payload: claims({ nbf: true }) }), "missing_claim"),
    no("malformed-not-a-string", "The grant is not a string.", 12345, "malformed"),
    no("malformed-two-parts", "Only two dot-separated parts.", jws().split(".").slice(0, 2).join("."), "malformed"),
    no("malformed-four-parts", "Four dot-separated parts.", jws() + ".x", "malformed"),
    no("malformed-header-not-base64url", "The header has base64 padding and a plus sign.", `${b64url(JSON.stringify(header()))}+.${jws().split(".")[1]}.${jws().split(".")[2]}`, "malformed"),
    no("malformed-header-padded", "The header is base64url with = padding.", `${b64url(JSON.stringify(header()))}=.${jws().split(".")[1]}.${jws().split(".")[2]}`, "malformed"),
    no("malformed-header-not-json", "The header decodes to text that is not JSON.", jws({ headerText: "not json" }), "malformed"),
    no("malformed-header-array", "The header is a JSON array.", jws({ headerText: "[]" }), "malformed"),
    no("malformed-payload-array", "The payload is a JSON array.", jws({ payloadText: "[]" }), "malformed"),
    no("malformed-payload-string", "The payload is a JSON string.", jws({ payloadText: '"x"' }), "malformed"),
    no("malformed-duplicate-claim", "The payload repeats a claim name, validly signed. The strict parser refuses it.", jws({ payloadText: JSON.stringify(claims()).replace(`"jti":"jti-0001"`, `"jti":"jti-0001","iss":"https://attacker.example"`) }), "malformed"),
    no("malformed-duplicate-header", "The header repeats a name, validly signed.", jws({ headerText: JSON.stringify(header()).replace(`"alg":"ES256"`, `"alg":"ES256","alg":"none"`) }), "malformed"),
    no("malformed-crit", "The header carries crit, which this profile does not support.", jws({ header: header({ crit: ["exp"] }) }), "malformed"),

    no("bad-type-jwt", "typ is JWT.", jws({ header: header({ typ: "JWT" }) }), "bad_type"),
    no("bad-type-missing", "typ is absent.", jws({ header: without(header(), "typ") }), "bad_type"),
    no("bad-type-case", "typ differs in case: compared as an exact string.", jws({ header: header({ typ: "OAUTH-WAG+JWT" }) }), "bad_type"),
    no("bad-type-before-alg", "typ and alg are both wrong: typ is reported first.", jws({ header: header({ typ: "JWT", alg: "none" }) }), "bad_type"),

    no("bad-alg-none", "alg none with an empty signature.", `${b64url(JSON.stringify(header({ alg: "none" })))}.${b64url(JSON.stringify(claims()))}.`, "bad_alg"),
    no("bad-alg-hs256", "alg HS256 (an attacker MACing with a public key).", jws({ header: header({ alg: "HS256" }) }), "bad_alg"),
    no("bad-alg-es384", "alg ES384: only ES256 is accepted.", jws({ header: header({ alg: "ES384" }) }), "bad_alg"),
    no("bad-alg-lowercase", "alg es256: compared as an exact string.", jws({ header: header({ alg: "es256" }) }), "bad_alg"),
    no("bad-alg-missing", "alg is absent.", jws({ header: without(header(), "alg") }), "bad_alg"),

    no("unknown-key-kid", "kid is in no key of the set.", jws({ header: header({ kid: "nope" }) }), "unknown_key"),
    no("unknown-key-no-kid", "The header has no kid.", jws({ header: without(header(), "kid") }), "unknown_key"),
    no("unknown-key-numeric-kid", "kid is a number, and the set has a key whose kid is the same number.", jws({ header: header({ kid: 7 }) }), "unknown_key", { keys: [{ ...JWK, kid: 7 }] }),
    no("unknown-key-header-jwk", "The header carries the attacker's own jwk and kid, and the grant is signed by it. Header keys are never used.", jws({ header: header({ kid: "attacker", jwk: publicJwk(OTHER_SECRET, { kid: "attacker" }) }), secret: OTHER_SECRET }), "unknown_key"),
    no("unknown-key-private-in-set", "Another key in the set carries a private d member: the whole set is refused.", jws(), "unknown_key", { keys: [JWK, { ...publicJwk(OTHER_SECRET, { kid: "other-key" }), d: b64url(OTHER_SECRET) }] }),
    no("unknown-key-private-selected", "The selected key carries d.", jws(), "unknown_key", { keys: [{ ...JWK, d: b64url(SECRET) }] }),
    no("unknown-key-duplicate-kid", "Two keys in the set share the kid.", jws(), "unknown_key", { keys: [JWK, { ...publicJwk(OTHER_SECRET), kid: KID }] }),
    no("unknown-key-wrong-curve", "The selected key is P-384 by name.", jws(), "unknown_key", { keys: [{ ...JWK, crv: "P-384" }] }),
    no("unknown-key-rsa", "The selected key is an RSA key.", jws(), "unknown_key", { keys: [{ kty: "RSA", kid: KID, n: "AQAB", e: "AQAB" }] }),
    no("unknown-key-wrong-kty", "The selected key has a valid P-256 point but kty OKP.", jws(), "unknown_key", { keys: [{ ...JWK, kty: "OKP" }] }),
    no("unknown-key-off-curve", "The selected key's point is not on the curve.", jws(), "unknown_key", { keys: [{ ...JWK, y: JWK.x }] }),
    no("unknown-key-enc-use", "The selected key is marked for encryption.", jws(), "unknown_key", { keys: [{ ...JWK, use: "enc" }] }),
    no("unknown-key-other-alg", "The selected key is restricted to another algorithm.", jws(), "unknown_key", { keys: [{ ...JWK, alg: "ES384" }] }),
    no("unknown-key-keys-not-a-list", "The caller passed no key list.", jws(), "unknown_key", { keys: {} }),

    no("bad-signature-tampered", "The payload was changed after signing (sub).", jws({ tamper: claims({ sub: "wimse://issuer.example/agent/other" }) }), "bad_signature"),
    no("bad-signature-other-key", "Signed by another P-256 key under the issuer's kid.", jws({ secret: OTHER_SECRET }), "bad_signature"),
    no("bad-signature-short", "The signature is 63 bytes.", jws({ sig: Buffer.alloc(63, 1) }), "bad_signature"),
    no("bad-signature-empty", "ES256 with an empty signature part.", jws({ sig: "" }), "bad_signature"),
    no("bad-signature-padded-s", "A valid signature with a zero byte inserted before s: 65 bytes that a lenient parser would read as the same (r, s).", jws({ sigFn: (sig) => Uint8Array.from([...sig.slice(0, 32), 0, ...sig.slice(32)]) }), "bad_signature"),
    no("bad-signature-non-canonical-base64url", "A valid signature whose last base64url character is an alias of the canonical one (spare bits set).", jws({ sigFn: (sig) => { const t = b64url(sig); const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"; return t.slice(0, -1) + A[A.indexOf(t.at(-1)!) ^ 1]; } }), "bad_signature"),
    no("bad-signature-der", "The signature is DER, not raw r||s.", jws({ sig: Buffer.from("3044022001010101010101010101010101010101010101010101010101010101010101010220010101010101010101010101010101010101010101010101010101010101010101", "hex") }), "bad_signature"),
    no("bad-signature-before-claims", "The signature is bad and the grant is also expired: the signature is reported first.", jws({ tamper: claims({ exp: NOW - 1000, iat: NOW - 1300 }), payload: claims() }), "bad_signature"),

    missing("iss", without(claims(), "iss")), missing("sub", without(claims(), "sub")), missing("aud", without(claims(), "aud")),
    missing("exp", without(claims(), "exp")), missing("iat", without(claims(), "iat")), missing("jti", without(claims(), "jti")),
    no("missing-exp-string", "exp is a string.", jws({ payload: claims({ exp: String(NOW + 270) }) }), "missing_claim"),
    no("missing-exp-boolean", "exp is true: a boolean is not a number.", jws({ payload: claims({ exp: true }) }), "missing_claim"),
    no("missing-iat-boolean", "iat is true.", jws({ payload: claims({ iat: true }) }), "missing_claim"),
    no("missing-exp-infinite", "exp is 1e999, which reads as infinity.", jws({ payloadText: JSON.stringify(claims()).replace(`"exp":${NOW + 270}`, `"exp":1e999`) }), "missing_claim"),
    no("missing-iat-null", "iat is null.", jws({ payload: claims({ iat: null }) }), "missing_claim"),
    no("missing-jti-empty", "jti is an empty string.", jws({ payload: claims({ jti: "" }) }), "missing_claim"),
    no("missing-sub-number", "sub is a number.", jws({ payload: claims({ sub: 5 }) }), "missing_claim"),
    no("missing-aud-empty-array", "aud is an empty array.", jws({ payload: claims({ aud: [] }) }), "missing_claim"),
    no("missing-aud-number", "aud is a number.", jws({ payload: claims({ aud: 5 }) }), "missing_claim"),
    no("missing-before-issuer", "iss is absent and aud is wrong: the missing claim is reported first.", jws({ payload: without(claims({ aud: "https://elsewhere.example" }), "iss") }), "missing_claim"),

    no("wrong-issuer", "iss is another issuer.", jws({ payload: claims({ iss: "https://other.example/wag" }) }), "wrong_issuer"),
    no("wrong-issuer-trailing-slash", "iss differs by a trailing slash: exact string comparison.", jws({ payload: claims({ iss: `${ISS}/` }) }), "wrong_issuer"),
    no("wrong-issuer-before-audience", "iss and aud are both wrong: iss is reported first.", jws({ payload: claims({ iss: "https://other.example/wag", aud: "https://elsewhere.example" }) }), "wrong_issuer"),

    no("wrong-audience", "aud is another server.", jws({ payload: claims({ aud: "https://elsewhere.example" }) }), "wrong_audience"),
    no("wrong-audience-one-of-array", "aud has the server and another server: every value must be ours.", jws({ payload: claims({ aud: [AUD, "https://elsewhere.example"] }) }), "wrong_audience"),
    no("wrong-audience-token-endpoint-unlisted", "aud is the token endpoint and the caller did not list it.", jws({ payload: claims({ aud: TOKEN }) }), "wrong_audience"),
    no("wrong-audience-case", "aud differs in case.", jws({ payload: claims({ aud: "https://AS.example" }) }), "wrong_audience"),
    no("wrong-audience-non-string-element", "aud holds a non-string value.", jws({ payload: claims({ aud: [AUD, 5] }) }), "wrong_audience"),
    no("wrong-audience-before-expiry", "aud is wrong and the grant is expired: aud is reported first.", jws({ payload: claims({ aud: "https://elsewhere.example", iat: NOW - 1300, exp: NOW - 1000 }) }), "wrong_audience"),

    no("expired", "exp is 60 seconds in the past: at the skew limit.", jws({ payload: claims({ iat: NOW - 360, exp: NOW - 60 }) }), "expired"),
    no("expired-no-skew", "exp is 1 second in the past and the caller allows no skew.", jws({ payload: claims({ iat: NOW - 301, exp: NOW - 1 }) }), "expired", { clockSkew: 0 }),
    no("expired-before-too-long", "The grant is both expired and too long: expired is reported first.", jws({ payload: claims({ iat: NOW - 5000, exp: NOW - 1000 }) }), "expired"),

    no("not-yet-valid", "iat is 61 seconds in the future.", jws({ payload: claims({ iat: NOW + 61, exp: NOW + 361 }) }), "not_yet_valid"),
    no("not-yet-valid-before-too-long", "iat is in the future and the lifetime is too long: not_yet_valid is reported first.", jws({ payload: claims({ iat: NOW + 100, exp: NOW + 900 }) }), "not_yet_valid"),

    no("too-long", "exp - iat is 601.", jws({ payload: claims({ iat: NOW - 30, exp: NOW + 571 }) }), "too_long"),
    no("too-long-custom-limit", "exp - iat is 301 and the caller allows 300.", jws({ payload: claims({ iat: NOW - 30, exp: NOW + 271 }) }), "too_long", { maxLifetime: 300 }),
  ];

  // ---------------------------------------------------------------- wagEntity
  const entity = await keyPairFromSeed(unhex(OEIS.entity.seed));
  const second = await keyPairFromSeed(unhex(OEIS.second.seed));
  const doc = async (base: Obj, kp = entity, ext?: unknown, eid = base.eid) => {
    const { proof: _p, extensions: _e, ...rest } = base;
    return signObject({ ...rest, eid, ...(ext === undefined ? {} : { extensions: { "openentity:wag": ext } }) } as Obj, kp, "2026-10-24T19:00:00Z");
  };
  const ident = (iss = ISS, sub = SUB) => ({ iss, sub });
  const ext = (identities: unknown, extra: Obj = {}) => ({ version: 1, identities, ...extra });
  const EID = OEIS.entity.eid, EID2 = OEIS.second.eid;
  const cl = (o: Obj = {}) => ({ iss: ISS, sub: SUB, entity: EID, ...o });
  const many = (n: number, at: number) => Array.from({ length: n }, (_, i) => (i === at ? ident() : ident(`https://p${i}.example/wag`, `agent-${i}`)));

  type E = { name: string; description: string; claims: Obj; document: unknown; expect: Obj };
  const e = (name: string, description: string, c: Obj, document: unknown, expect: Obj): E => ({ name, description, claims: c, document, expect });
  const confirmed = { result: "confirmed", eid: EID }, unconfirmed = { result: "unconfirmed" }, mismatch = { result: "mismatch" };
  const good = await doc(BASE_DOC, entity, ext([ident()]));
  const tampered = { ...good, extensions: { "openentity:wag": ext([ident(ISS, "wimse://issuer.example/agent/stolen")]) } };
  const listing = await doc(BASE_DOC, entity, ext([ident(ISS, "wimse://issuer.example/agent/stolen")]));
  const entityCases: E[] = [
    e("none-no-entity-claim", "The grant has no entity claim.", without(cl(), "entity"), good, { result: "none" }),
    e("none-no-claim-no-document", "No entity claim: the document is not even looked at.", without(cl(), "entity"), null, { result: "none" }),
    e("confirmed", "The document is for the named EID, its proof verifies and it lists this (iss, sub).", cl(), good, confirmed),
    e("confirmed-second-of-two", "The matching entry is the second of two.", cl(), await doc(BASE_DOC, entity, ext([ident("https://p0.example/wag", "agent-0"), ident()])), confirmed),
    e("confirmed-sixteen", "Sixteen identities, the match is the last.", cl(), await doc(BASE_DOC, entity, ext(many(16, 15))), confirmed),
    e("confirmed-extra-claims", "Other grant claims do not matter.", cl({ aud: AUD, jti: "x", scope: "read" }), good, confirmed),

    e("unconfirmed-different-sub", "The document lists the issuer but another sub.", cl({ sub: "wimse://issuer.example/agent/other" }), good, unconfirmed),
    e("unconfirmed-different-iss", "The document lists the sub under another issuer.", cl({ iss: "https://other.example/wag" }), good, unconfirmed),
    e("unconfirmed-iss-trailing-slash", "iss differs by a trailing slash: no normalisation.", cl({ iss: `${ISS}/` }), good, unconfirmed),
    e("unconfirmed-sub-case", "sub differs in case.", cl({ sub: SUB.toUpperCase() }), good, unconfirmed),
    e("unconfirmed-no-extension", "The document has no openentity:wag extension.", cl(), await doc(BASE_DOC), unconfirmed),
    e("unconfirmed-other-extension-only", "The document has another extension only.", cl(), await signObject({ ...without(BASE_DOC, "proof"), extensions: { "org.example:thing": { a: 1 } } } as Obj, entity, "2026-10-24T19:00:00Z"), unconfirmed),
    e("unconfirmed-version-2", "version is 2.", cl(), await doc(BASE_DOC, entity, { version: 2, identities: [ident()] }), unconfirmed),
    e("unconfirmed-version-string", "version is the string \"1\".", cl(), await doc(BASE_DOC, entity, { version: "1", identities: [ident()] }), unconfirmed),
    e("unconfirmed-version-true", "version is true.", cl(), await doc(BASE_DOC, entity, { version: true, identities: [ident()] }), unconfirmed),
    e("unconfirmed-seventeen", "Seventeen identities, one of them the match: the extension is malformed, so nothing is confirmed.", cl(), await doc(BASE_DOC, entity, ext(many(17, 0))), unconfirmed),
    e("unconfirmed-empty-list", "No identities.", cl(), await doc(BASE_DOC, entity, ext([])), unconfirmed),
    e("unconfirmed-identities-not-a-list", "identities is an object.", cl(), await doc(BASE_DOC, entity, ext(ident())), unconfirmed),
    e("unconfirmed-extension-not-an-object", "The extension is a string.", cl(), await doc(BASE_DOC, entity, "wag"), unconfirmed),
    e("unconfirmed-extension-extra-field", "The extension has a field besides version and identities.", cl(), await doc(BASE_DOC, entity, ext([ident()], { note: "x" })), unconfirmed),
    e("unconfirmed-extension-no-version", "The extension has no version.", cl(), await doc(BASE_DOC, entity, { identities: [ident()] }), unconfirmed),
    e("unconfirmed-entry-extra-field", "An entry has a third field.", cl(), await doc(BASE_DOC, entity, ext([{ ...ident(), label: "x" }])), unconfirmed),
    e("unconfirmed-entry-missing-sub", "An entry has no sub.", cl(), await doc(BASE_DOC, entity, ext([{ iss: ISS }])), unconfirmed),
    e("unconfirmed-entry-number-sub", "An entry's sub is a number.", cl({ sub: "5" }), await doc(BASE_DOC, entity, ext([ident(ISS, 5 as never)])), unconfirmed),
    e("unconfirmed-entry-null", "An entry is null.", cl(), await doc(BASE_DOC, entity, ext([null])), unconfirmed),
    e("unconfirmed-bad-entry-beside-good", "One malformed entry beside the matching one: the extension is malformed as a whole.", cl(), await doc(BASE_DOC, entity, ext([ident(), { iss: ISS, sub: 5 }])), unconfirmed),
    e("unconfirmed-iss-http", "The listed iss is http, not https.", cl({ iss: "http://issuer.example/wag" }), await doc(BASE_DOC, entity, ext([ident("http://issuer.example/wag")])), unconfirmed),
    e("unconfirmed-iss-query", "The listed iss has a query.", cl({ iss: `${ISS}?a=1` }), await doc(BASE_DOC, entity, ext([ident(`${ISS}?a=1`)])), unconfirmed),
    e("unconfirmed-iss-fragment", "The listed iss has a fragment.", cl({ iss: `${ISS}#x` }), await doc(BASE_DOC, entity, ext([ident(`${ISS}#x`)])), unconfirmed),
    e("unconfirmed-iss-too-long", "The listed iss is 513 characters.", cl({ iss: `https://${"a".repeat(505)}` }), await doc(BASE_DOC, entity, ext([ident(`https://${"a".repeat(505)}`)])), unconfirmed),
    e("unconfirmed-sub-empty", "The listed sub is empty.", cl({ sub: "" }), await doc(BASE_DOC, entity, ext([ident(ISS, "")])), unconfirmed),
    e("unconfirmed-sub-too-long", "The listed sub is 513 characters.", cl({ sub: "s".repeat(513) }), await doc(BASE_DOC, entity, ext([ident(ISS, "s".repeat(513))])), unconfirmed),
    e("unconfirmed-entity-not-a-string", "The grant's entity claim is a number.", cl({ entity: 5 }), good, unconfirmed),
    e("unconfirmed-entity-null", "The grant's entity claim is null.", cl({ entity: null }), good, unconfirmed),
    e("confirmed-sub-512", "A 512 character sub is allowed.", cl({ sub: "s".repeat(512) }), await doc(BASE_DOC, entity, ext([ident(ISS, "s".repeat(512))])), confirmed),

    e("mismatch-other-eid", "The document is a valid, signed document of another entity that lists the same (iss, sub).", cl(), await doc(BASE_DOC, second, ext([ident()]), EID2), mismatch),
    e("mismatch-names-another-eid-signed-by-entity", "The document is signed by the entity's key but its eid field names another entity: the grant's entity is not the document's eid.", cl(), await doc(BASE_DOC, entity, ext([ident()]), EID2), mismatch),
    e("mismatch-tampered-document", "The listing was edited after signing so that it names this (iss, sub): the proof fails.", cl(), tampered, mismatch),
    e("unconfirmed-genuine-document-lists-other-sub", "Control for the tampered case: the genuine document, with a good proof, lists another sub.", cl({ sub: SUB }), listing, unconfirmed),
    e("mismatch-signed-by-another-key", "The document names the EID but is signed by another entity's key: the signer is not the EID.", cl(), await doc(BASE_DOC, second, ext([ident()]), EID), mismatch),
    e("mismatch-no-proof", "The document has no proof.", cl(), without(good, "proof"), mismatch),
    e("mismatch-null-document", "The document is null.", cl(), null, mismatch),
    e("mismatch-document-is-a-list", "The document is an array.", cl(), [good], mismatch),
    e("mismatch-eid-case", "The grant's entity differs from the document eid in case: exact string comparison.", cl({ entity: EID.toLowerCase().replace("z6mk", "Z6MK") }), good, mismatch),
  ];

  return {
    "wag-1/vectors.json": {
      description: "WAG profile vectors (spec/wag-profile.md). verify: verifyWag(case.grant, {...context, ...case.context}) must equal `expect`: {ok: true, claims, header} (the decoded payload and header) or {ok: false, error}. context holds issuer, audience, now and keys (the issuer's JWKS keys list); a case's context replaces single fields (audiences, maxLifetime, clockSkew, keys). entity: wagEntity(case.claims, case.document) must equal `expect`: {result: \"none\"|\"unconfirmed\"|\"mismatch\"} or {result: \"confirmed\", eid}. Every error code of section 4 and every rule of sections 3 and 5 has a case that fails when the rule is removed.",
      warning: WARNING,
      issuer_key: { seed_text: SEED_TEXT, secret_hex: hex(SECRET), kid: KID },
      context,
      verify: cases,
      entity: entityCases,
    },
  };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const { mkdirSync, writeFileSync } = await import("node:fs");
  const { serialize } = await import("./gen-vectors.ts");
  const dir = new URL("../../../test-vectors/", import.meta.url);
  for (const [path, v] of Object.entries(await buildWagVectors())) {
    mkdirSync(new URL(path.split("/")[0] + "/", dir), { recursive: true });
    writeFileSync(new URL(path, dir), serialize(v));
  }
  console.log("wrote wag-1 vectors to", dir.pathname);
}
