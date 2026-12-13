"""Workload Authorization Grants (spec/wag-profile.md): verify a grant for an authorization server, and resolve the Open Entity it names.

WAG is an IETF Internet-Draft, draft-carleton-workload-authz-grant (tracking -02), by Paul Carleton (Anthropic), Nick Steele (OpenAI),
Aaron Parecki (Okta), Arndt Schwenkschuster (Defakto Security) and Brian Campbell (Ping Identity). Open Entity does not author it;
this module implements the checks an authorization server runs on a grant and the profile's link between a grant and an Entity Document.
tests/test_wag.py runs test-vectors/wag-1; sdk/ts runs the same file. Results are dicts shaped like the TS SDK's.
"""
import math
import re
import sys
import time

from cryptography.hazmat.primitives.asymmetric import ec

from .core import default_resolver, parse_json, verify_object
from .owner import _b64u, _ecdsa, _Fail

_HTTPS = re.compile(r"https://[\x21-\x7e]+")


def _finite(v) -> bool:
    """A JSON number JavaScript reads as finite: never a bool, and an int beyond the double range is Infinity there."""
    return not isinstance(v, bool) and (isinstance(v, int) and abs(v) <= sys.float_info.max or isinstance(v, float) and math.isfinite(v))


def _str(v) -> bool:
    return isinstance(v, str) and v != ""


def _decode(part: str, what: str) -> dict:
    b = _b64u(part)
    if b is None:
        raise _Fail("malformed", f"{what} is not strict base64url")
    try:
        v = parse_json(b.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):  # InvalidInputError is a ValueError
        raise _Fail("malformed", f"{what} is not JSON") from None
    if not isinstance(v, dict):
        raise _Fail("malformed", f"{what} must be a JSON object")
    return v


def _point(k: dict):
    """The selected key as a public key object, or None when it is not a public ES256 P-256 key."""
    if k.get("kty") != "EC" or k.get("crv") != "P-256" or k.get("use", "sig") != "sig" or k.get("alg", "ES256") != "ES256":
        return None
    x, y = _b64u(k.get("x")), _b64u(k.get("y"))
    if x is None or y is None or len(x) != 32 or len(y) != 32:
        return None
    try:
        return ec.EllipticCurvePublicNumbers(int.from_bytes(x, "big"), int.from_bytes(y, "big"), ec.SECP256R1()).public_key()
    except ValueError:
        return None


def verify_wag(grant, *, issuer: str, audience: str, keys, audiences=None, now: int | None = None, max_lifetime: float = 600,
               clock_skew: float = 60) -> dict:
    """Verify a Workload Authorization Grant (a compact JWS, ES256, `typ` `oauth-wag+jwt`) for the authorization server `audience`.

    `issuer` is the exact `iss` the server registered; `keys` is the issuer's JWKS `keys` list (public P-256 JWKs with `kid`), fetched
    by the caller. Every `aud` value must equal `audience` or one of `audiences` (for example the token endpoint URL).
    Checks run in this order and the first failure is returned: malformed, bad_type, bad_alg, unknown_key, bad_signature,
    missing_claim, wrong_issuer, wrong_audience, expired, not_yet_valid, too_long. `nbf` is optional; when present it must be a finite
    number (else missing_claim) and, like `iat`, a value more than `clock_skew` in the future is not_yet_valid. Only the key selected by the header `kid` is
    used; `jwk`, `jku`, `x5c` and `x5u` in the header are ignored. A JWKS in which any key carries a private `d` member is refused
    (`unknown_key`), as is one whose `kid` match is not exactly one ES256 P-256 public key. Replay is the caller's job: store `iss`
    and `jti` until `exp` and refuse a repeat. The grant is a bearer token. WAG is draft-carleton-workload-authz-grant (IETF
    Internet-Draft, tracking -02); this implements spec/wag-profile.md section 4.
    Returns {"ok": True, "claims", "header"} or {"ok": False, "error", "message"}."""
    try:
        if not isinstance(grant, str):
            raise _Fail("malformed", "grant must be a compact JWS string")
        parts = grant.split(".")
        if len(parts) != 3:
            raise _Fail("malformed", "a compact JWS has three parts")
        header, claims = _decode(parts[0], "header"), _decode(parts[1], "payload")
        if header.get("typ") != "oauth-wag+jwt":
            raise _Fail("bad_type", f"typ {header.get('typ')} is not oauth-wag+jwt")
        if header.get("alg") != "ES256":
            raise _Fail("bad_alg", f"alg {header.get('alg')} is not ES256")
        if "crit" in header:
            raise _Fail("malformed", "crit extensions are not supported")
        ks = keys if isinstance(keys, list) else []
        kid = header.get("kid")
        hit = [k for k in ks if isinstance(k, dict) and isinstance(kid, str) and k.get("kid") == kid]
        if any(isinstance(k, dict) and "d" in k for k in ks):
            raise _Fail("unknown_key", "the key set contains a private key")
        pub = _point(hit[0]) if len(hit) == 1 else None
        if pub is None:
            raise _Fail("unknown_key", "kid does not select exactly one ES256 P-256 public key")
        sig = _b64u(parts[2])
        if sig is None or len(sig) != 64 or not _ecdsa(sig, f"{parts[0]}.{parts[1]}".encode("ascii"), pub, False, False):
            raise _Fail("bad_signature", "the ES256 signature does not verify")

        aud = claims.get("aud")
        for k in ("iss", "sub", "jti"):
            if not _str(claims.get(k)):
                raise _Fail("missing_claim", f"{k} must be a non-empty string")
        if not (_str(aud) or isinstance(aud, list) and aud):
            raise _Fail("missing_claim", "aud must be a string or a non-empty array")
        for k in ("exp", "iat"):
            if not _finite(claims.get(k)):
                raise _Fail("missing_claim", f"{k} must be a finite number")
        if "nbf" in claims and not _finite(claims["nbf"]):
            raise _Fail("missing_claim", "nbf must be a finite number when present")
        now = int(time.time()) if now is None else now
        if claims["iss"] != issuer:
            raise _Fail("wrong_issuer", f"iss {claims['iss']} is not {issuer}")
        accepted = [audience, *(audiences or [])]
        if not all(isinstance(a, str) and a in accepted for a in (aud if isinstance(aud, list) else [aud])):
            raise _Fail("wrong_audience", "aud names a server other than this one")
        if now >= claims["exp"] + clock_skew:
            raise _Fail("expired", "the grant expired")
        if claims["iat"] > now + clock_skew:
            raise _Fail("not_yet_valid", "the grant is issued in the future")
        if "nbf" in claims and claims["nbf"] > now + clock_skew:
            raise _Fail("not_yet_valid", "the grant is not valid yet (nbf)")
        if claims["exp"] - claims["iat"] > max_lifetime:
            raise _Fail("too_long", f"the grant lives longer than {max_lifetime} seconds")
        return {"ok": True, "claims": claims, "header": header}
    except _Fail as x:
        return {"ok": False, "error": x.code, "message": str(x)}


def _identities(ext):
    """The `openentity:wag` extension's identities (profile section 3), or None when the extension is malformed in any way."""
    if not isinstance(ext, dict) or set(ext) != {"version", "identities"} or isinstance(ext["version"], bool) or ext["version"] != 1:
        return None
    ids = ext["identities"]
    if not isinstance(ids, list) or not 1 <= len(ids) <= 16:
        return None
    for i in ids:
        if not isinstance(i, dict) or set(i) != {"iss", "sub"} or not isinstance(i["iss"], str) or not isinstance(i["sub"], str):
            return None
        if not _HTTPS.fullmatch(i["iss"]) or "?" in i["iss"] or "#" in i["iss"] or len(i["iss"]) > 512 or not 1 <= len(i["sub"]) <= 512:
            return None
    return ids


def wag_entity(claims: dict, document, resolver=default_resolver) -> dict:
    """Profile section 5: does the Entity Document of the grant's `entity` claim list this grant's (iss, sub)?

    `claims` come from a verified grant (verify_wag); `document` is the entity's current Entity Document, already parsed; `resolver`
    goes to verify_object (did:key and did:pkh resolve offline, did:web needs one). Returns {"result": "none"} (no `entity` claim),
    {"result": "confirmed", "eid"}, {"result": "unconfirmed"} (no listing, no extension, a malformed extension, or a non-string
    `entity`) or {"result": "mismatch"} (the document is for another EID, or its proof does not verify with the EID as signer).
    Exact string comparison only."""
    if "entity" not in claims:
        return {"result": "none"}
    ent, iss, sub = claims["entity"], claims.get("iss"), claims.get("sub")
    if not isinstance(ent, str) or not isinstance(iss, str) or not isinstance(sub, str):
        return {"result": "unconfirmed"}
    if not isinstance(document, dict) or document.get("eid") != ent:
        return {"result": "mismatch"}
    ok, signer = verify_object(document, resolver)
    if not ok or signer != ent:
        return {"result": "mismatch"}
    exts = document.get("extensions")
    ids = _identities(exts.get("openentity:wag") if isinstance(exts, dict) else None)
    if ids is not None and any(i["iss"] == iss and i["sub"] == sub for i in ids):
        return {"result": "confirmed", "eid": ent}
    return {"result": "unconfirmed"}
