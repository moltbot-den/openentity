"""trust(eid): one TrustReport from registry reads only (ADR 0002). Every attestation and revocation is verified
locally against its issuer's key; any failure returns an untrusted report (fail closed). Cached for 5 minutes."""
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone

from . import client, core
from .httpsig import _did_web_url, _ed25519_methods
from .errors import InvalidInputError, VerificationError

MOLTBOTDEN, CLAWGRC = "did:web:moltbotden.com", "did:web:api.clawgrc.com"
SMA = ("did:web:securemyagent.ai", "did:pkh:eip155:8453:0x62fef02E2859726EC1c0B534853Ad2cdd5FdDE1a")
TIER, POSTURE, VIOLATION = "trust_tier", "custom:securemyagent:security_posture", "custom:clawgrc:violation"
ACCEPT = {TIER: (MOLTBOTDEN, CLAWGRC), POSTURE: SMA, VIOLATION: (CLAWGRC,)}  # claim_type -> issuers read; others are ignored
CACHE_SECONDS = 300
_MAX_HOPS = 16
_cache: dict = {}


def identity_state(eid: str, registry: str = client.DEFAULT_REGISTRY, *, fetch=client._request) -> dict:
    """Whether an identity is still in use. A signature stays valid for ever, so a good signature says nothing about this.

    `state` is `active` (`successor`: its newest EID when it was rotated), `unlisted` (this registry has no such entity, so no withdrawal can
    exist for it), `withdrawn` or `recovered` (final: do not accept the key; recovered means it was lost or stolen, and `successor` is the new
    one), or `unknown` (it could not be read, which is not a yes). Follows rotations: withdrawing or recovering the newest key ends the old
    ones too. Never raises."""
    base, at = registry.rstrip("/"), core.normalize_eid(eid)

    def unknown(why) -> dict:
        return {"state": "unknown", "error": str(why)}
    for hop in range(_MAX_HOPS):
        if odd := core.not_plain(at):
            return unknown(f"{at}: {odd}")
        try:
            e = fetch(f"{base}/v1/entities/{core.in_path(at)}")
        except Exception as x:  # anything: network, registry, JSON
            # Only the registry's own word counts. Any web server answers 404, so a wrong address must not read as "never withdrawn".
            own = hop == 0 and getattr(x, "status", None) == 404 and getattr(x, "code", None) == "entity_not_found"
            return {"state": "unlisted"} if own else unknown(x or type(x).__name__)
        if not isinstance(e, dict):
            return unknown("the registry's answer is not an entity")
        moved = {"successor": at} if hop else {}
        if not isinstance(e.get("eid"), str) or not core.same_eid(core.normalize_eid(e["eid"]), at):
            return unknown(f"the registry answered for {e.get('eid')}")
        if e.get("withdrawn") is True:
            return {"state": "withdrawn", **({"since": e["withdrawn_at"]} if isinstance(e.get("withdrawn_at"), str) else {}), **moved}
        lineage = e.get("lineage")
        if e.get("withdrawn") is not False or not isinstance(lineage, dict) or "successor" not in lineage:
            return unknown("the registry does not say whether this identity is in use")
        nxt, link = lineage["successor"], lineage.get("successor_link")
        if nxt is None:
            return {"state": "active", **moved}
        if not isinstance(nxt, str) or not isinstance(link, dict) or not isinstance(link.get("basis"), str):
            return unknown("the registry does not say how this identity was replaced")
        if link["basis"] == "recovery":
            since = (link.get("link") or {}).get("created") if isinstance(link.get("link"), dict) else None
            return {"state": "recovered", **({"since": since} if isinstance(since, str) else {}), "successor": nxt}
        at = core.normalize_eid(nxt)
    return unknown(f"more than {_MAX_HOPS} rotations")


@dataclass(frozen=True)
class TrustReport:
    eid: str
    ok: bool  # False: a read failed, a signature did not verify, or the identity is withdrawn, recovered or in an unknown state. Treat it as untrusted.
    error: str | None = None
    level: str | None = None  # registry level, "L0" to "L3"
    withdrawn: bool = False
    trust_tier: dict = field(default_factory=dict)  # issuer DID -> newest live tier (0 to 4)
    security_posture: dict | None = None  # claim of the newest live custom:securemyagent:security_posture
    violations: list = field(default_factory=list)  # live custom:clawgrc:violation: issuer, severity, policy, observed_at, sha256
    revocations: list = field(default_factory=list)  # verified revocations of the accepted attestations
    state: dict = field(default_factory=lambda: {"state": "unknown"})  # whether the identity is still in use (identity_state)


def did_web_resolver(fetch=client._request):
    """did:web through /.well-known/did.json (or <path>/did.json): any Ed25519 key of the document verifies; everything else
    offline."""
    def resolve(did: str) -> dict:
        if not did.startswith("did:web:"):
            return core.default_resolver(did)
        return {"ed25519": list(_ed25519_methods(did, fetch(_did_web_url(did))).values())}
    return resolve


def trust(eid: str, registry: str = client.DEFAULT_REGISTRY, *, now: datetime | None = None, fetch=client._request,
          resolver=None) -> TrustReport:
    key = (registry, eid)
    hit = _cache.get(key)
    if hit and time.monotonic() - hit[0] < CACHE_SECONDS:
        return hit[1]
    try:
        report = _read(eid, registry.rstrip("/"), now or datetime.now(timezone.utc), fetch, resolver or did_web_resolver(fetch))
    except Exception as e:  # fail closed on anything: network, registry, schema, signature
        return TrustReport(eid, False, f"{type(e).__name__}: {e}")
    if report.state["state"] != "unknown":  # the next call asks again
        _cache[key] = (time.monotonic(), report)
    return report


def _read(eid, base, now, fetch, resolver) -> TrustReport:
    if not eid.startswith("did:"):
        raise InvalidInputError("eid must be a DID")
    first = f"{base}/v1/entities/{core.in_path(core.normalize_eid(eid))}"
    ent = fetch(first)
    if ent["eid"] != eid:
        raise VerificationError(f"registry answered for {ent['eid']}")
    rows = fetch(f"{first}/attestations")["attestations"]
    tiers, posture, violations, revocations = {}, None, [], []
    for r in sorted(rows, key=lambda r: r["attestation"]["created"], reverse=True):
        a, ct = r["attestation"], r["attestation"].get("claim_type")
        if a.get("issuer", "").lower() not in {i.lower() for i in ACCEPT.get(ct, ())}:
            continue
        if r.get("inherited_from") and ct != VIOLATION:
            continue  # a rotation does not carry positive claims; a strike follows the entity
        sha, ended = r["sha256"], core._ts(a["expires"]) <= now
        if a["subject"] != (r.get("inherited_from") or eid) or core.canonical_hash(a).hex() != sha:
            raise VerificationError(f"attestation {sha} does not match what the registry served")
        ok, signer = core.verify_object(a, resolver)
        if not ok or signer != a["issuer"]:
            raise VerificationError(f"attestation {sha}: {signer}")
        rv = r.get("revocation")
        if rv:
            ok, signer = core.verify_object(rv, resolver)
            if not ok or signer != a["issuer"] or rv["attestation_sha256"] != sha:
                raise VerificationError(f"revocation of {sha}: {signer}")
            revocations.append({"sha256": sha, "claim_type": ct, "issuer": a["issuer"], "reason": rv.get("reason"), "at": rv["created"]})
        elif r.get("revoked_at"):
            raise VerificationError(f"registry reports a revocation of {sha} it does not carry")
        if ended or rv:
            continue
        c = a["claim"]
        if ct == TIER:
            tiers.setdefault(a["issuer"], c["tier"])
        elif ct == POSTURE:
            posture = posture or c
        else:
            violations.append({"issuer": a["issuer"], "severity": c["severity"], "policy": c["policy"], "observed_at": c["observed_at"], "sha256": sha})
    # The entity read above is the first hop; only a replaced identity costs more reads.
    state = identity_state(eid, base, fetch=lambda u: ent if u == first else fetch(u))
    ended = core.ended_text(state)
    return TrustReport(eid, not ended, ended, ent["level"], state["state"] == "withdrawn", tiers, posture, violations, revocations, state)


def clear_trust_cache() -> None:
    _cache.clear()
