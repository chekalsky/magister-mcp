from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from magister_mcp import magister_auto
from magister_mcp.core import Store
from magister_mcp.magister_auto import Attempt, Credentials, ensure_session
from magister_mcp.magister_session import MagisterSession, load_session, save_session
from magister_mcp.magister_source import MagisterProblem

NOW = datetime(2026, 12, 4, 9, tzinfo=UTC)
CREDENTIALS = Credentials("demo-school", "invented-username", "fixture-password", "")


def test_startup_reuses_verified_session_and_renews_at_expiry(tmp_path: Path) -> None:
    path = tmp_path / "session.json"
    now = NOW
    logins = []
    verified = []

    def login(school, username, password, code):
        assert (school, username, password) == (
            CREDENTIALS.school,
            CREDENTIALS.username,
            CREDENTIALS.password,
        )
        logins.append(now)
        access_token = f"invented.session.{len(logins)}"
        return MagisterSession(school, access_token, now + timedelta(hours=1))

    def verify(session):
        verified.append(session.access_token)

    def attempt(*, verify_saved=True):
        return ensure_session(
            path,
            CREDENTIALS,
            verify_saved=verify_saved,
            login=login,
            verify=verify,
            clock=lambda: now,
        )

    assert attempt() == Attempt("ready", 3600)
    assert logins == [NOW] and verified == ["invented.session.1"]
    saved = load_session(path)
    assert saved is not None and saved.account_key == CREDENTIALS.account_key()
    assert path.stat().st_mode & 0o777 == 0o600

    assert attempt() == Attempt("ready", 3600)
    assert logins == [NOW] and verified == ["invented.session.1"] * 2
    assert attempt(verify_saved=False) == Attempt("ready", 3600)
    assert verified == ["invented.session.1"] * 2

    now = NOW + timedelta(hours=1)
    assert attempt(verify_saved=False) == Attempt("ready", 3600)
    assert logins == [NOW, now] and verified[-1] == "invented.session.2"
    assert load_session(path).access_token == "invented.session.2"


def test_rejected_bearer_is_replaced_once_and_failed_login_is_not_saved(tmp_path: Path) -> None:
    path = tmp_path / "session.json"
    saved = MagisterSession(
        CREDENTIALS.school,
        "invented.stale.session",
        NOW + timedelta(hours=1),
        CREDENTIALS.account_key(),
    )
    save_session(path, saved)
    logins = []

    def login(*args):
        logins.append(1)
        return MagisterSession(CREDENTIALS.school, "invented.invalid", NOW + timedelta(hours=1))

    def reject(session):
        raise MagisterProblem("auth_required")

    with pytest.raises(MagisterProblem, match="^auth_required$"):
        ensure_session(
            path, CREDENTIALS, verify_saved=True, login=login, verify=reject, clock=lambda: NOW
        )
    assert logins == [1]
    assert load_session(path) is None


def test_another_accounts_token_is_not_used_for_verification(tmp_path: Path) -> None:
    path = tmp_path / "session.json"
    other = Credentials(CREDENTIALS.school, "other-fixture", "other-fixture", "")
    save_session(
        path,
        MagisterSession(
            other.school, "invented.unrelated", NOW + timedelta(hours=1), other.account_key()
        ),
    )
    replacement = MagisterSession(
        CREDENTIALS.school, "invented.replacement", NOW + timedelta(hours=1)
    )
    checked = []
    assert ensure_session(
        path,
        CREDENTIALS,
        verify_saved=True,
        login=lambda *args: replacement,
        verify=checked.append,
        clock=lambda: NOW,
    ) == Attempt("ready", 3600)
    assert checked == [replacement]
    assert load_session(path).account_key == CREDENTIALS.account_key()


def test_credentials_come_from_compose_environment() -> None:
    env = {
        "MAGISTER_SCHOOL": "demo-school",
        "MAGISTER_USERNAME": " invented-username ",
        "MAGISTER_PASSWORD": "fixture-password",
    }
    config = Credentials.from_env(env)
    assert config == CREDENTIALS
    assert config.username not in repr(config)
    assert config.password not in repr(config)
    with pytest.raises(MagisterProblem, match="^auth_required$"):
        config.one_time_code()

    assert (
        Credentials.from_env(env | {"MAGISTER_TOTP_SECRET": "JBSWY3DPEHPK3PXP"})
        .one_time_code()
        .isdigit()
    )
    with pytest.raises(ValueError, match="credentials"):
        Credentials.from_env(env | {"MAGISTER_PASSWORD": ""})


def test_worker_backs_off_and_stops_on_auth_rejection(tmp_path, monkeypatch, caplog) -> None:
    results = iter([Attempt("rate_limited", 420), Attempt("unavailable"), Attempt("auth_required")])
    delays = []

    async def attempt():
        return next(results)

    async def sleep(delay):
        delays.append(delay)

    monkeypatch.setattr(magister_auto, "_attempt", attempt)
    monkeypatch.setattr(magister_auto.asyncio, "sleep", sleep)
    store = Store(tmp_path / "cache.sqlite3")
    asyncio.run(magister_auto.maintain(store, asyncio.Event()))
    assert delays == [420, 120]
    assert store.admin_state()["source_state"] == "reauthentication_required"
    assert "Magister session needs operator attention" in caplog.text


def test_missing_credentials_is_a_bounded_worker_result(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("MAGISTER_SCHOOL", "demo-school")
    monkeypatch.setenv("MAGISTER_USERNAME", "")
    monkeypatch.setenv("MAGISTER_PASSWORD", "")
    monkeypatch.setenv("MAGISTER_STATE_DIR", str(tmp_path))
    assert asyncio.run(magister_auto._attempt()) == Attempt("configuration_error")


def test_worker_stops_with_update_guidance_on_protocol_failure(tmp_path, monkeypatch, caplog):
    calls = []

    async def attempt():
        calls.append(1)
        return Attempt("protocol_error")

    async def sleep(delay):
        pytest.fail("An unsupported login protocol must not retry")

    monkeypatch.setattr(magister_auto, "_attempt", attempt)
    monkeypatch.setattr(magister_auto.asyncio, "sleep", sleep)
    store = Store(tmp_path / "cache.sqlite3")
    asyncio.run(magister_auto.maintain(store, asyncio.Event()))
    assert calls == [1]
    assert store.admin_state()["source_state"] == "degraded"
    assert "Update the application and restart it" in caplog.text
    assert "credentials" not in caplog.text
