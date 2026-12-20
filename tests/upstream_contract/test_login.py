from __future__ import annotations

import io
import json
import sys
from datetime import UTC, datetime, timedelta
from email.message import Message
from urllib.parse import parse_qs, urlencode, urlsplit
from urllib.request import HTTPSHandler
from urllib.response import addinfourl

import pytest

from magister_mcp import magister_auto, magister_probe
from magister_mcp.magister_session import MagisterSession, load_session
from magister_mcp.magister_source import MagisterProblem, sign_in

NOW = datetime(2026, 12, 4, 9, tzinfo=UTC)
AUTH = "https://accounts.magister.net"
SCHOOL = "https://demo-school.magister.net"
USER = "invented-user"
PASSWORD = "fixture-password"
TOKEN = "fixture-access-token"


class LoginHTTPS(HTTPSHandler):
    def __init__(
        self,
        *,
        final_destination="valid",
        challenge="soft-token",
        selector=None,
        password_redirect=False,
        bundle=b'(n=["1234"],["0"].map',
        authcode="1234",
        challenge_errors=None,
        error_status=200,
    ):
        super().__init__()
        self.calls = []
        self.state = ""
        self.nonce = ""
        self.final_destination = final_destination
        self.challenge = challenge
        self.selector = selector
        self.password_redirect = password_redirect
        self.bundle = bundle
        self.authcode = authcode
        self.challenge_errors = challenge_errors or {}
        self.error_status = error_status

    def https_open(self, request):
        url = urlsplit(request.full_url)
        origin = f"{url.scheme}://{url.netloc}"
        method = request.get_method()
        self.calls.append((method, origin, url.path))
        assert not request.has_header("Authorization")
        status = 200
        headers = Message()
        payload: dict | bytes
        if origin == SCHOOL:
            assert method == "GET" and url.path == "/oidc_config.js"
            assert not request.has_header("Cookie")
            payload = (
                f"client_id: 'invented-id',\nredirect_uri: '{SCHOOL}/callback',\n"
                "response_type: 'id_token token',\nacr_values: 'invented-acr',\n"
            ).encode()
        else:
            assert origin == AUTH
            match url.path:
                case "/.well-known/openid-configuration":
                    payload = {"authorization_endpoint": AUTH + "/connect/authorize"}
                case "/connect/authorize":
                    values = parse_qs(url.query)
                    self.state = values["state"][0]
                    self.nonce = values["nonce"][0]
                    assert self.state != self.nonce
                    assert values["redirect_uri"] == [SCHOOL + "/callback"]
                    status = 302
                    headers["Location"] = "/login?sessionId=fixture&returnUrl=%2Fcontinue"
                    payload = b""
                case "/login":
                    headers["Set-Cookie"] = "XSRF-TOKEN=fixture-xsrf; Path=/; Secure"
                    payload = b'<script src="js/account-demo.js"></script>'
                case "/js/account-demo.js":
                    payload = self.bundle
                case "/challenges/current":
                    payload = {"action": "username"}
                case "/challenges/username":
                    payload = (
                        {"action": "password"}
                        if self.selector is None
                        else {
                            "action": "userselector",
                            "users": self.selector,
                        }
                    )
                case "/challenges/select-user":
                    assert json.loads(request.data)["userId"] == 2
                    payload = {"action": "password"}
                case "/challenges/password":
                    assert json.loads(request.data)["password"] == PASSWORD
                    if self.password_redirect:
                        status = 307
                        headers["Location"] = "https://unexpected.invalid/login"
                        payload = b""
                    elif self.challenge:
                        payload = {"action": self.challenge}
                    else:
                        payload = {"redirectURL": "/finish"}
                case "/challenges/soft-token":
                    assert json.loads(request.data)["Code"] == "123456"
                    payload = {"redirectURL": "/finish"}
                case "/finish":
                    status = 302
                    if self.final_destination == "foreign":
                        headers["Location"] = "https://unexpected.invalid/callback"
                    elif self.final_destination == "wrong-path":
                        headers["Location"] = SCHOOL + "/unexpected"
                    else:
                        callback_state = (
                            self.state if self.final_destination == "valid" else "wrong-state"
                        )
                        fields = {
                            "state": callback_state,
                            "access_token": TOKEN,
                            "expires_in": "600",
                        }
                        headers["Location"] = SCHOOL + "/callback#" + urlencode(fields)
                    payload = b""
                case _:
                    pytest.fail("Unexpected auth request")
            if url.path.startswith("/challenges/"):
                if error := self.challenge_errors.get(url.path):
                    payload = {"error": error}
                    status = self.error_status
                assert method == "POST"
                content = json.loads(request.data)
                assert content["sessionId"] == "fixture"
                assert content["authCode"] == self.authcode
                assert request.get_header("X-xsrf-token") == "fixture-xsrf"
                assert "fixture-xsrf" in request.get_header("Cookie")
                if url.path in (
                    "/challenges/current",
                    "/challenges/username",
                    "/challenges/select-user",
                ):
                    assert "password" not in content

        raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        if isinstance(payload, dict):
            headers["Content-Type"] = "application/json"
        response = addinfourl(io.BytesIO(raw), headers, request.full_url, status)
        response.msg = "fixture"
        return response


def attempt(handler, code=lambda: "123456"):
    return sign_in("demo-school", USER, PASSWORD, code, https_handler=handler, clock=lambda: NOW)


def test_sign_in_with_mfa_and_exact_account_match(capsys) -> None:
    users = [{"id": 1, "username": "different"}, {"id": 2, "username": USER.upper()}]
    handler = LoginHTTPS(selector=users)
    session = attempt(handler)
    assert session.school == "demo-school"
    assert session.access_token == TOKEN
    assert session.expires_at == NOW + timedelta(minutes=10)
    assert ("POST", AUTH, "/challenges/soft-token") in handler.calls
    assert all(not path.startswith("/api/") and path != "/callback" for _, _, path in handler.calls)
    assert capsys.readouterr() == ("", "")

    again = LoginHTTPS(challenge=None)
    attempt(again, code=lambda: pytest.fail("MFA was not requested"))
    assert (again.state, again.nonce) != (handler.state, handler.nonce)


@pytest.mark.parametrize("challenge", [None, "soft-token"])
@pytest.mark.parametrize(
    ("bundle", "authcode"),
    [
        (b'(n=["1111","2222"],["1","0"].map', "22221111"),
        (
            b"a=`1111`;b=`2222`;function f(){let e=[a,b];"
            b"return[`1`,`0`].map(t=>e[parseInt(t)||0]).join(``)}",
            "22221111",
        ),
        (
            b"$a=\"1111\";var b='2222';function f(){let $e=[$a,b];"
            b'return["0",\'1\'].map($t=>$e[parseInt($t)||0]).join("")}',
            "11112222",
        ),
    ],
)
def test_login_bundle_formats_reach_verified_callback(bundle, authcode, challenge, capsys) -> None:
    handler = LoginHTTPS(bundle=bundle, authcode=authcode, challenge=challenge)
    session = attempt(handler)
    assert session.access_token == TOKEN
    assert session.expires_at == NOW + timedelta(minutes=10)
    assert ("POST", AUTH, "/challenges/password") in handler.calls
    assert capsys.readouterr() == ("", "")


@pytest.mark.parametrize(
    "bundle",
    [
        b"unsupported-bundle",
        b'(n=["1111"],["1"].map',
        b"a=`1111`;let e=[missing];return[`0`].map(t=>e[parseInt(t)||0]).join(``)",
        b"a=`1111`;a=`2222`;let e=[a];return[`0`].map(t=>e[parseInt(t)||0]).join(``)",
        b"a=`1111`;let e=[a];return[`0`].map(t=>other[t]).join(``)",
    ],
)
def test_unknown_login_bundle_stops_before_challenges(bundle, capsys) -> None:
    handler = LoginHTTPS(bundle=bundle)
    with pytest.raises(MagisterProblem, match="^unsupported$"):
        attempt(handler)
    assert all(not path.startswith("/challenges/") for _, _, path in handler.calls)
    assert capsys.readouterr() == ("", "")


@pytest.mark.parametrize("endpoint", ["current", "username"])
@pytest.mark.parametrize("error_status", [200, 400])
@pytest.mark.parametrize(
    ("error", "outcome"),
    [("AuthCodeValidation", "unsupported"), ("InvalidCredentials", "auth_required")],
)
def test_login_code_rejection_is_distinct_from_bad_credentials(
    endpoint, error_status, error, outcome, capsys
):
    path = f"/challenges/{endpoint}"
    handler = LoginHTTPS(challenge_errors={path: error}, error_status=error_status)
    with pytest.raises(MagisterProblem, match=f"^{outcome}$"):
        attempt(handler)
    assert handler.calls[-1] == ("POST", AUTH, path)
    assert all(call[2] != "/challenges/password" for call in handler.calls)
    assert capsys.readouterr() == ("", "")


def test_unsupported_login_protocol_is_a_bounded_worker_result(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("MAGISTER_SCHOOL", "demo-school")
    monkeypatch.setenv("MAGISTER_USERNAME", USER)
    monkeypatch.setenv("MAGISTER_PASSWORD", PASSWORD)
    monkeypatch.setenv("MAGISTER_STATE_DIR", str(tmp_path))
    handler = LoginHTTPS(challenge_errors={"/challenges/current": "AuthCodeValidation"})

    def refresh(store, session_file, credentials):
        return magister_auto.ensure_session(
            session_file,
            credentials,
            verify_saved=True,
            login=lambda *args: attempt(handler),
            verify=lambda session: pytest.fail("Rejected login must not verify an account"),
        )

    monkeypatch.setattr(magister_auto, "refresh_magister", refresh)
    assert magister_auto._run_attempt() == magister_auto.Attempt("protocol_error")
    assert not (tmp_path / "magister-session.json").exists()
    assert handler.calls[-1] == ("POST", AUTH, "/challenges/current")
    assert capsys.readouterr() == ("", "")


@pytest.mark.parametrize(
    ("kwargs", "outcome"),
    [
        ({"selector": [{"id": 1, "username": "different"}]}, "auth_required"),
        (
            {"selector": [{"id": 1, "username": USER}, {"id": 2, "username": USER.upper()}]},
            "auth_required",
        ),
        ({"final_destination": "wrong-state"}, "auth_required"),
        ({"final_destination": "foreign"}, "denied"),
        ({"final_destination": "wrong-path"}, "denied"),
        ({"password_redirect": True}, "unavailable"),
        ({"challenge": "pairfidopromo"}, "auth_required"),
        ({"challenge": "unsupported-sso"}, "auth_required"),
    ],
)
def test_sign_in_stops_on_unexpected_identity_or_redirect(kwargs, outcome, capsys) -> None:
    handler = LoginHTTPS(**kwargs)
    with pytest.raises(MagisterProblem, match=f"^{outcome}$"):
        attempt(handler)
    if "selector" in kwargs:
        assert all(path != "/challenges/password" for _, _, path in handler.calls)
    assert all(origin in {AUTH, SCHOOL} for _, origin, _ in handler.calls)
    assert capsys.readouterr() == ("", "")


@pytest.mark.parametrize("account_accepted", [False, True])
def test_setup_saves_a_bearer_only_after_its_account_is_checked(
    tmp_path, monkeypatch, capsys, account_accepted
) -> None:
    path = tmp_path / "session.json"
    monkeypatch.setattr(
        sys, "argv", ["magister_probe", "--session-file", str(path), "--sign-in", "demo-school"]
    )
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    answers = iter([USER, PASSWORD])
    monkeypatch.setattr(magister_probe, "_read_secret", lambda prompt: next(answers))
    session = MagisterSession("demo-school", TOKEN, NOW + timedelta(hours=1))
    monkeypatch.setattr(magister_probe, "sign_in", lambda *args: session)

    class Account:
        def __init__(self, value, key):
            assert value is session

        def check_account(self):
            assert not path.exists()
            if not account_accepted:
                raise MagisterProblem("auth_required")

    monkeypatch.setattr(magister_probe, "MagisterSource", Account)
    assert magister_probe.main() == (0 if account_accepted else 1)
    assert load_session(path) == (session if account_accepted else None)
    output = capsys.readouterr()
    assert all(value not in output.out + output.err for value in (USER, PASSWORD, TOKEN))
