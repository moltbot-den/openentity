"""wag_token and wag_exchange against real local servers: a fake OpenEntity Account (checks every RFC 9421 signature) and a fake
relying service. Loopback http is allowed by the SDK for tests; everything else must be https. Mirrors sdk/ts/test/wag-client.test.ts."""
import json
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from test_client import KP as HOME_KP, home, run  # noqa: F401  (home: an OPENENTITY_HOME holding one saved entity)

import openentity
from openentity import core

KP = core.KeyPair(bytes(range(1, 33)))  # published throwaway seed, test-vectors/keys.json
SIG = ("signature", "signature-input", "content-digest")


class Fake:
    """A server whose answers come from `handler(hit, origin)` -> dict(status, json, text, headers) or None (404)."""

    def __init__(self, handler):
        self.hits = []
        fake = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _do(self):
                n = int(self.headers.get("content-length") or 0)
                hit = {"method": self.command, "path": self.path, "headers": {k.lower(): v for k, v in self.headers.items()}, "body": self.rfile.read(n).decode()}
                fake.hits.append(hit)
                r = handler(hit, fake.origin) or {"status": 404, "json": {"error": "not_found"}}
                body = r["text"] if "text" in r else "" if "json" not in r else json.dumps(r["json"])
                self.send_response(r.get("status", 200))
                for k, v in {"content-type": "application/json", **r.get("headers", {})}.items():
                    self.send_header(k, v)
                self.send_header("content-length", str(len(body.encode())))
                self.end_headers()
                self.wfile.write(body.encode())

            do_GET = do_POST = _do

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.origin = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=lambda: self.server.serve_forever(0.01), daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def fakes():
    made = []
    yield lambda h: made.append(Fake(h)) or made[-1]
    for f in made:
        f.close()


def account(fakes, over=None):
    verified = []

    def h(hit, origin):
        if hit["path"] != "/wag/token":
            return None
        if over:
            return over
        verified.append(openentity.verify_request(hit["method"], origin + hit["path"], hit["headers"], hit["body"].encode()))
        aud = json.loads(hit["body"])["audience"]
        return {"json": {"grant": f"grant.for.{aud}", "issued_token_type": "urn:ietf:params:oauth:token-type:wag", "expires_in": 300,
                         "issuer": f"{origin}/wag", "subject": KP.did, "audience": aud}}

    a = fakes(h)
    a.verified = verified
    return a


def relying(fakes, **over):
    def h(hit, o):
        route = over.get(hit["path"]) or over.get(f"{hit['method']} {hit['path']}")
        if route:
            return route(hit, o)
        if hit["path"] == "/.well-known/oauth-protected-resource/mcp":
            return {"json": {"resource": f"{o}/mcp", "authorization_servers": [o]}}
        if hit["path"] == "/.well-known/oauth-authorization-server":
            return {"json": {"issuer": o, "token_endpoint": f"{o}/token"}}
        if hit["method"] == "POST" and hit["path"] == "/token":
            f = dict(urllib.parse.parse_qsl(hit["body"]))
            return {"json": {"access_token": f"at:{f['assertion']}:{f['resource']}:{f.get('scope')}", "token_type": "Bearer", "expires_in": 3600}}
        return None

    return fakes(h)


def test_wag_token_sends_one_signed_request_and_returns_the_answer(fakes):
    acc = account(fakes)
    t = openentity.wag_token("https://as.example", KP, scope="a b", aud_tenant="agent-1", account=acc.origin)
    assert t["grant"] == "grant.for.https://as.example"
    assert json.loads(acc.hits[0]["body"]) == {"audience": "https://as.example", "scope": "a b", "aud_tenant": "agent-1"}
    assert acc.verified[0]["did"] == KP.did
    openentity.wag_token("https://as.example", KP, account=acc.origin)
    assert json.loads(acc.hits[1]["body"]) == {"audience": "https://as.example"}


def test_wag_token_surfaces_the_service_code_and_refuses_bad_input(fakes):
    acc = account(fakes, {"status": 423, "json": {"error": "agent_paused", "message": "paused by owner"}})
    with pytest.raises(openentity.OpenEntityError) as e:
        openentity.wag_token("https://as.example", KP, account=acc.origin)
    assert (e.value.code, e.value.status) == ("agent_paused", 423)
    with pytest.raises(openentity.InvalidInputError):
        openentity.wag_token("", KP)
    with pytest.raises(openentity.InvalidInputError):
        openentity.wag_token("https://as.example", KP, account="http://account.example")


def test_wag_token_does_not_follow_a_redirect_from_the_account_host(fakes):
    trap = fakes(lambda h, o: {"json": {}})
    acc = account(fakes, {"status": 307, "headers": {"location": trap.origin + "/steal"}})
    with pytest.raises(openentity.OpenEntityError):
        openentity.wag_token("https://as.example", KP, account=acc.origin)
    assert trap.hits == []


def test_exchange_through_the_401_hint(fakes):
    rel = relying(fakes, **{
        "/mcp": lambda h, o: {"status": 401, "headers": {"www-authenticate": f'Bearer resource_metadata="{o}/hint/prm"'}},
        "/hint/prm": lambda h, o: {"json": {"resource": f"{o}/mcp", "authorization_servers": [o, "https://ignored.example"]}}})
    acc = account(fakes)
    r = openentity.wag_exchange(f"{rel.origin}/mcp", KP, scope="read write", account=acc.origin)
    assert json.loads(acc.hits[0]["body"])["audience"] == rel.origin
    assert (r["issuer"], r["token_endpoint"], r["resource"]) == (rel.origin, f"{rel.origin}/token", f"{rel.origin}/mcp")
    assert r["response"]["access_token"] == f"at:grant.for.{rel.origin}:{rel.origin}/mcp:read write"
    assert [h for h in rel.hits if h["method"] == "POST"][0]["headers"]["content-type"] == "application/x-www-form-urlencoded"


def test_exchange_path_well_known_and_issuer_path(fakes):
    rel = relying(fakes, **{
        "/.well-known/oauth-protected-resource/mcp": lambda h, o: {"json": {"resource": f"{o}/mcp", "authorization_servers": [f"{o}/tenant/one"]}},
        "/.well-known/oauth-authorization-server/tenant/one": lambda h, o: {"json": {"issuer": f"{o}/tenant/one", "token_endpoint": f"{o}/token"}}})
    acc = account(fakes)
    r = openentity.wag_exchange(f"{rel.origin}/mcp", KP, account=acc.origin)
    assert r["issuer"] == f"{rel.origin}/tenant/one"
    assert json.loads(acc.hits[0]["body"])["audience"] == f"{rel.origin}/tenant/one"


def test_exchange_origin_well_known_and_openid_configuration(fakes):
    rel = relying(fakes, **{
        "/.well-known/oauth-protected-resource/mcp": lambda h, o: {"status": 404},
        "/.well-known/oauth-protected-resource": lambda h, o: {"json": {"resource": o, "authorization_servers": [o]}},
        "/.well-known/oauth-authorization-server": lambda h, o: {"status": 404},
        "/.well-known/openid-configuration": lambda h, o: {"json": {"issuer": o, "token_endpoint": f"{o}/token"}}})
    acc = account(fakes)
    r = openentity.wag_exchange(f"{rel.origin}/mcp", KP, account=acc.origin)
    assert r["resource"] == rel.origin and r["response"]["token_type"] == "Bearer"


def test_exchange_refuses_an_issuer_mismatch_before_any_grant_is_requested(fakes):
    rel = relying(fakes, **{"/.well-known/oauth-authorization-server": lambda h, o: {"json": {"issuer": "https://evil.example", "token_endpoint": f"{o}/token"}}})
    acc = account(fakes)
    with pytest.raises(openentity.VerificationError):
        openentity.wag_exchange(f"{rel.origin}/mcp", KP, account=acc.origin)
    assert acc.hits == []


def test_exchange_refuses_a_cross_origin_resource_before_any_grant_is_requested(fakes):
    rel = relying(fakes, **{"/.well-known/oauth-protected-resource/mcp": lambda h, o: {"json": {"resource": "https://other.example/mcp", "authorization_servers": [o]}}})
    acc = account(fakes)
    with pytest.raises(openentity.VerificationError):
        openentity.wag_exchange(f"{rel.origin}/mcp", KP, account=acc.origin)
    assert acc.hits == []


def test_exchange_never_follows_a_redirect(fakes):
    trap = fakes(lambda h, o: {"json": {}})
    acc = account(fakes)
    probe = relying(fakes, **{"/mcp": lambda h, o: {"status": 302, "headers": {"location": trap.origin + "/probe"}},
                              "/.well-known/oauth-protected-resource/mcp": lambda h, o: {"status": 302, "headers": {"location": trap.origin + "/prm"}}})
    with pytest.raises(openentity.OpenEntityError) as e:
        openentity.wag_exchange(f"{probe.origin}/mcp", KP, account=acc.origin)
    assert e.value.code == "discovery_failed"
    token = relying(fakes, **{"POST /token": lambda h, o: {"status": 307, "headers": {"location": trap.origin + "/grant"}}})
    with pytest.raises(openentity.OpenEntityError):
        openentity.wag_exchange(f"{token.origin}/mcp", KP, account=acc.origin)
    assert trap.hits == []


def test_exchange_surfaces_the_oauth_error(fakes):
    rel = relying(fakes, **{"POST /token": lambda h, o: {"status": 400, "json": {"error": "invalid_grant", "error_description": "no agent is bound to this subject"}}})
    acc = account(fakes)
    with pytest.raises(openentity.OpenEntityError) as e:
        openentity.wag_exchange(f"{rel.origin}/mcp", KP, account=acc.origin)
    assert (e.value.code, str(e.value), e.value.status) == ("invalid_grant", "no agent is bound to this subject", 400)


def test_signature_headers_go_to_the_account_service_and_never_to_the_relying_host(fakes):
    rel = relying(fakes)
    acc = account(fakes)
    openentity.wag_exchange(f"{rel.origin}/mcp", KP, account=acc.origin)
    assert all(k in h["headers"] for h in acc.hits for k in SIG)
    assert len(rel.hits) >= 3
    assert not any(k in h["headers"] for h in rel.hits for k in SIG)
    assert not any(KP.did in h["body"] for h in rel.hits)


def test_exchange_accepts_only_https_urls(fakes):
    acc = account(fakes)
    for url in ("http://relying.example/mcp", "ftp://relying.example/mcp", "https://user:pw@relying.example/mcp", "not a url"):
        with pytest.raises(openentity.InvalidInputError):
            openentity.wag_exchange(url, KP, account=acc.origin)
    assert acc.hits == []


def test_exchange_refuses_a_large_document_and_a_token_answer_without_access_token(fakes):
    acc = account(fakes)
    big = relying(fakes, **{"/.well-known/oauth-protected-resource/mcp": lambda h, o: {"text": "x" * 1_100_000}})
    with pytest.raises(openentity.OpenEntityError) as e:
        openentity.wag_exchange(f"{big.origin}/mcp", KP, account=acc.origin)
    assert e.value.code == "discovery_failed"
    bare = relying(fakes, **{"POST /token": lambda h, o: {"json": {"token_type": "Bearer"}}})
    with pytest.raises(openentity.OpenEntityError) as e:
        openentity.wag_exchange(f"{bare.origin}/mcp", KP, account=acc.origin)
    assert e.value.code == "token_error"


def test_cli_wag_token_and_exchange(fakes, home, capsys):
    acc = account(fakes)
    rel = relying(fakes)
    flags = ["--account", acc.origin]
    code, out, _ = run(capsys, "wag", "token", "--aud", "https://as.example", "--scope", "a b", "--tenant", "agent-1", *flags)
    assert (code, out) == (0, "grant.for.https://as.example\n")
    assert json.loads(acc.hits[0]["body"]) == {"audience": "https://as.example", "scope": "a b", "aud_tenant": "agent-1"}
    assert acc.verified[0]["did"] == HOME_KP.did
    code, out, _ = run(capsys, "wag", "token", "--aud", "https://as.example", "--json", *flags)
    assert json.loads(out)["subject"] == KP.did and code == 0
    code, out, _ = run(capsys, "wag", "exchange", f"{rel.origin}/mcp", *flags)
    assert (code, out) == (0, f"at:grant.for.{rel.origin}:{rel.origin}/mcp:None\n")
    code, out, _ = run(capsys, "wag", "exchange", f"{rel.origin}/mcp", "--json", *flags)
    assert json.loads(out) == {"issuer": rel.origin, "token_endpoint": f"{rel.origin}/token", "resource": f"{rel.origin}/mcp",
                               "response": {"access_token": f"at:grant.for.{rel.origin}:{rel.origin}/mcp:None", "token_type": "Bearer", "expires_in": 3600}}
    assert [run(capsys, "wag", *a)[0] for a in (["token"], ["exchange"], ["nope"])] == [1, 1, 1]
    acc.close()
    assert run(capsys, "wag", "token", "--aud", "https://as.example", *flags)[0] != 0
