"""trust(): built from registry reads, every signature checked locally, fail closed."""
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import unquote

import pytest

from openentity import cli, core, issuer, report
from openentity.errors import RegistryError
from openentity.report import CLAWGRC, MOLTBOTDEN, POSTURE, SMA, TIER, VIOLATION, trust

SUBJECT = core.KeyPair(b"\1" * 32).did
KEYS = {d: core.KeyPair(bytes([i]) * 32) for i, d in enumerate([MOLTBOTDEN, CLAWGRC, SMA[0], "did:web:evil.example"], 10)}
NOW = datetime.now(timezone.utc)


def att(did, ct, claim, **kw):
    return issuer.sign_attestation(KEYS[did], SUBJECT, ct, claim, issuer=did, now=kw.pop("now", NOW - timedelta(hours=1)), **kw)


def row(a, rev=None, **kw):
    return {"sha256": core.canonical_hash(a).hex(), "attestation": a, "revocation": rev, "revoked_at": rev and rev["created"], **kw}


class Registry:
    """A fake registry plus the issuers' did.json files."""
    def __init__(self, rows, **entity):
        self.rows, self.entity, self.calls = rows, {"eid": SUBJECT, "level": "L2", "withdrawn": False, "lineage": {"successor": None}, **entity}, []

    def __call__(self, url, body=None, headers=None):
        self.calls.append(url)
        if url.endswith("/did.json"):
            host = url.split("/")[2]
            return issuer.build_did_document(f"did:web:{host}", KEYS[f"did:web:{host}"].public)
        return {"attestations": self.rows} if url.endswith("/attestations") else self.entity


@pytest.fixture(autouse=True)
def fresh():
    report._cache.clear()


def full():
    tier_old = att(MOLTBOTDEN, TIER, {"tier": 1, "platform": "moltbotden"}, ttl=timedelta(days=60), now=NOW - timedelta(days=2))
    tier_new = att(MOLTBOTDEN, TIER, {"tier": 3, "platform": "moltbotden"})
    grc = att(CLAWGRC, TIER, {"tier": 2, "platform": "clawgrc"})
    posture = att(SMA[0], POSTURE, {"score_band": "A", "checks_passed": [], "scanner_version": "1", "evidence_hash": "0" * 64})
    viol = att(CLAWGRC, VIOLATION, {"policy": "p", "severity": "high", "evidence_hash": "0" * 64, "observed_at": "2026-10-01T00:00:00Z"})
    old_viol = att(CLAWGRC, VIOLATION, {"policy": "q", "severity": "low", "evidence_hash": "0" * 64, "observed_at": "2026-09-01T00:00:00Z"})
    rev = issuer.sign_revocation(KEYS[CLAWGRC], old_viol, issuer=CLAWGRC, reason="dispute upheld", now=NOW)
    return [row(a) for a in (tier_old, tier_new, grc, posture, viol)] + [row(old_viol, rev)], viol, old_viol


def test_report_from_registry_reads_only():
    rows, viol, old = full()
    reg = Registry(rows)
    r = trust(SUBJECT, fetch=reg)
    assert r.ok and r.level == "L2" and not r.withdrawn
    assert r.trust_tier == {MOLTBOTDEN: 3, CLAWGRC: 2}  # newest per issuer
    assert r.security_posture["score_band"] == "A"
    assert [(v["severity"], v["policy"]) for v in r.violations] == [("high", "p")]  # the revoked strike is not active
    assert [(x["sha256"], x["reason"]) for x in r.revocations] == [(core.canonical_hash(old).hex(), "dispute upheld")]
    assert all(u.startswith(("https://openentity.org/v1/", "https://moltbotden.com", "https://api.clawgrc.com", "https://securemyagent.ai")) for u in reg.calls)


def test_cache_holds_five_minutes():
    reg = Registry(full()[0])
    trust(SUBJECT, fetch=reg)
    n = len(reg.calls)
    assert trust(SUBJECT, fetch=reg) is trust(SUBJECT, fetch=reg) and len(reg.calls) == n
    report._cache[("https://openentity.org", SUBJECT)] = (report.time.monotonic() - 301, None)
    assert trust(SUBJECT, fetch=reg).ok and len(reg.calls) > n


def test_fails_closed():
    good = att(MOLTBOTDEN, TIER, {"tier": 4, "platform": "moltbotden"})
    forged = {**good, "claim": {"tier": 4, "platform": "evil"}}
    other_key = issuer.sign_attestation(KEYS["did:web:evil.example"], SUBJECT, TIER, {"tier": 4, "platform": "x"}, issuer=MOLTBOTDEN, now=NOW)
    viol = att(CLAWGRC, VIOLATION, {"policy": "p", "severity": "critical", "evidence_hash": "0" * 64, "observed_at": "2026-10-01T00:00:00Z"})
    fake_rev = issuer.sign_revocation(KEYS[MOLTBOTDEN], viol, issuer=CLAWGRC, now=NOW)  # signed by a key that is not the issuer's
    cases = {
        "forged claim": [{**row(good), "attestation": forged}],
        "signed by another key": [row(other_key)],
        "hidden strike (bad revocation)": [row(viol, fake_rev)],
        "revocation not carried": [{**row(viol), "revoked_at": "2026-10-02T00:00:00Z"}],
        "wrong subject": [row(issuer.sign_attestation(KEYS[MOLTBOTDEN], SUBJECT[:-1] + "x", TIER, {"tier": 4, "platform": "x"}, issuer=MOLTBOTDEN, now=NOW))],
    }
    for name, rows in cases.items():
        r = trust(SUBJECT, fetch=Registry(rows))
        assert not r.ok and r.error and r.trust_tier == {} and r.level is None, name
        report._cache.clear()

    def down(*a, **k):
        raise OSError("registry down")
    assert not trust(SUBJECT, fetch=down).ok
    assert not trust("not-a-did", fetch=Registry([])).ok
    assert not trust(SUBJECT, fetch=Registry([], eid="did:key:other")).ok  # registry answered for someone else


def test_expired_and_unlisted_issuers_are_ignored_and_not_fetched():
    expired = att(MOLTBOTDEN, TIER, {"tier": 4, "platform": "m"}, ttl=timedelta(days=1), now=NOW - timedelta(days=3))
    stranger = att("did:web:evil.example", TIER, {"tier": 4, "platform": "x"})
    reg = Registry([row(expired), row(stranger)])
    r = trust(SUBJECT, fetch=reg)
    assert r.ok and r.trust_tier == {} and not any("evil.example" in u for u in reg.calls)


def test_withdrawn_is_reported():
    r = trust(SUBJECT, fetch=Registry([], withdrawn=True))
    assert r.withdrawn and not r.ok


_FORGED = json.loads((Path(__file__).resolve().parents[3] / "test-vectors" / "forged-1" / "cases.json").read_text())["cases"]


@pytest.mark.parametrize("case", _FORGED, ids=[c["name"] for c in _FORGED])
def test_the_signer_is_the_identity_the_object_names(case, tmp_path, capsys):
    """Every signature here is valid. The same cases as the TypeScript SDK, and the command line offline."""
    ok, who = core.verify_object(case["object"])
    assert ok is case["ok"], who
    if "signer" in case:
        assert who == case["signer"]
    f = tmp_path / "o.json"
    f.write_text(json.dumps(case["object"]))
    code = cli.main(["verify", str(f), "--offline"])
    last = capsys.readouterr().out.strip().splitlines()[-1]
    assert (code, last.split(":")[0]) == ((3, "VALID RECORD, RECOVERY NOT PROVEN") if case.get("unproven") else (0, "VALID RECORD, STATE NOT CHECKED") if case["ok"] else (3, "VERIFICATION FAILED"))


def test_a_recovery_link_while_the_registry_does_not_answer(tmp_path, capsys):
    f = tmp_path / "o.json"
    f.write_text(json.dumps(next(c for c in _FORGED if c.get("unproven"))["object"]))
    assert cli.main(["verify", str(f), "--registry", "http://127.0.0.1:9"]) == 2  # not a final no
    assert "STATE UNKNOWN" in capsys.readouterr().out.strip().splitlines()[-1]


def test_a_type_that_is_not_text_fails_with_a_message(tmp_path, capsys):
    f = tmp_path / "o.json"
    f.write_text('{"type": ["Declaration"]}')
    assert cli.main(["verify", str(f), "--offline"]) == 3 and "cannot tell what kind" in capsys.readouterr().out


_CASES = json.loads((Path(__file__).resolve().parents[3] / "test-vectors" / "identity-state-1" / "cases.json").read_text())["cases"]


@pytest.mark.parametrize("case", _CASES, ids=[c["name"] for c in _CASES])
def test_identity_state(case):
    """Whether an identity is still in use: the same cases as the TypeScript SDK."""
    def fetch(url):
        e = case["entities"].get(unquote(url.split("/v1/entities/")[1]), {"error": "entity_not_found"})
        if e in ("down", "404 page") or (e and "error" in e):
            raise RegistryError(503 if e == "down" else 404, e)
        return e
    s = report.identity_state(case.get("eid", "did:key:z6MkA"), "https://r.example", fetch=fetch)
    if case["state"]["state"] == "unknown":
        assert s["state"] == "unknown" and s["error"]
    else:
        assert s == case["state"]
    assert (core.ended_text(s) is None) == (s["state"] in ("active", "unlisted"))  # everything else must be refused


def test_recovered_and_unknown_are_not_trusted():
    nxt = "did:key:z6MkNext"
    to = lambda basis: {"lineage": {"successor": nxt, "successor_link": {"basis": basis, "link": {"created": "2027-01-02T00:00:00Z"}}}}

    def read(entity, **after):
        report._cache.clear()
        reg = Registry([], **entity)
        return trust(SUBJECT, fetch=lambda u: {"eid": nxt, "withdrawn": False, "lineage": {"successor": None}, **after} if u.endswith(nxt) else reg(u))
    r = read(to("recovery"))
    assert not r.ok and r.state["state"] == "recovered" and r.state["successor"] == nxt
    r = read(to("rotation"), withdrawn=True)
    assert not r.ok and r.withdrawn and r.state["successor"] == nxt
    assert read(to("rotation")).ok
    assert not read({"lineage": None}).ok


def test_a_presentation_by_an_ended_identity():
    kp, nonce = core.KeyPair(b"\1" * 32), "n" * 32
    p = core.build_presentation(kp, "https://b.example", nonce)
    r = core.verify_presentation(p, "https://b.example", nonce)
    assert r["ok"] and r["state"] == {"state": "not_checked"}
    checked = lambda state: core.verify_presentation(p, "https://b.example", nonce, check_state=lambda eid: {"state": state})
    assert all(checked(s)["ok"] for s in ("active", "unlisted"))
    for s in ("withdrawn", "recovered", "unknown"):
        r = checked(s)
        assert not r["ok"] and r["state"]["state"] == s and s in r["errors"][0]


DID_WEB = json.loads((Path(__file__).resolve().parents[3] / "test-vectors/did-web-1/vectors.json").read_text())


@pytest.mark.parametrize("case", DID_WEB["cases"], ids=lambda c: c["name"])
def test_did_web_issuer_vectors(case):
    urls = []
    resolver = report.did_web_resolver(lambda url: (urls.append(url), case["document"] if url == case["url"] else None)[1])
    ok, signer = core.verify_object(case["attestation"], resolver)
    assert urls == [case["url"]]
    assert ({"ok": True, "signer": signer} if ok else {"ok": False}) == case["expect"]
