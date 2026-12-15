"""WAG profile vectors (test-vectors/wag-1): the same file sdk/ts runs."""
import json
import pathlib

import pytest

import openentity as oe

V = json.loads((pathlib.Path(__file__).parents[3] / "test-vectors" / "wag-1" / "vectors.json").read_text())


@pytest.mark.parametrize("c", V["verify"], ids=lambda c: c["name"])
def test_verify_wag(c):
    x = {**V["context"], **c.get("context", {})}
    r = oe.verify_wag(c["grant"], issuer=x["issuer"], audience=x["audience"], keys=x["keys"], audiences=x.get("audiences"), now=x["now"],
                      max_lifetime=x.get("maxLifetime", 600), clock_skew=x.get("clockSkew", 60))
    got = {"ok": True, "claims": r["claims"], "header": r["header"]} if r["ok"] else {"ok": False, "error": r["error"]}
    assert got == c["expect"], r.get("message")


def test_now_defaults_to_the_clock():
    x = V["context"]
    assert oe.verify_wag(V["verify"][0]["grant"], issuer=x["issuer"], audience=x["audience"], keys=x["keys"])["error"] == "expired"


@pytest.mark.parametrize("c", V["entity"], ids=lambda c: c["name"])
def test_wag_entity(c):
    assert oe.wag_entity(c["claims"], c["document"]) == c["expect"]
