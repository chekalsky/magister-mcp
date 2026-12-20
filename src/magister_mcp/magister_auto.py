"""Maintain one optional, local-only Magister session outside the app event loop."""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import secrets
import sys
from collections.abc import Callable, Mapping
from contextlib import suppress
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from math import ceil
from pathlib import Path
from typing import Literal

from ._vendor.magister import generate_totp
from .core import SYNC_INTERVAL_SECONDS, Store
from .magister_session import (
    MagisterSession,
    _private_directory,
    load_session,
    save_session,
    school_host,
)
from .magister_source import MagisterProblem, MagisterSource, sign_in

LOG = logging.getLogger("uvicorn.error")
Status = Literal[
    "ready", "auth_required", "configuration_error", "protocol_error", "unavailable", "rate_limited"
]
FAILURES = {
    "auth_required": "Magister session needs operator attention. Update credentials or complete sign-in.",
    "configuration_error": "Magister session configuration failed. Check the school and credentials in Compose.",
    "protocol_error": "Magister login protocol is unsupported. Update the application and restart it.",
    "unavailable": "Magister session temporarily unavailable. The application will retry.",
    "rate_limited": "Magister session rate-limited. The application will retry later.",
}


def _utcnow() -> datetime:
    return datetime.now(UTC)


@dataclass(frozen=True)
class Credentials:
    school: str
    username: str = field(repr=False)
    password: str = field(repr=False)
    totp: str = field(repr=False)

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> Credentials:
        school = env.get("MAGISTER_SCHOOL", "")
        school_host(school)
        username = env.get("MAGISTER_USERNAME", "").strip()
        password = env.get("MAGISTER_PASSWORD", "")
        totp = env.get("MAGISTER_TOTP_SECRET", "").strip()
        if (
            not username
            or not password
            or len(username) > 320
            or len(password) > 1024
            or len(totp) > 256
        ):
            raise ValueError("Invalid Magister credentials")
        return cls(school, username, password, totp)

    def account_key(self) -> str:
        value = f"{self.school}\0{self.username.casefold()}".encode()
        return hashlib.sha256(value).hexdigest()

    def one_time_code(self) -> str:
        if not self.totp:
            raise MagisterProblem("auth_required")
        try:
            code: str = generate_totp(self.totp)
        except ValueError:
            raise MagisterProblem("invalid_input") from None
        return code


@dataclass(frozen=True)
class Attempt:
    status: Status
    seconds: int = 0


def _check_account(session: MagisterSession) -> None:
    MagisterSource(session, secrets.token_bytes(32)).check_account()


def ensure_session(
    session_file: Path,
    credentials: Credentials,
    *,
    verify_saved: bool,
    login: Callable[[str, str, str, Callable[[], str]], MagisterSession] = sign_in,
    verify: Callable[[MagisterSession], None] = _check_account,
    clock: Callable[[], datetime] = _utcnow,
) -> Attempt:
    """Reuse an unexpired matching bearer or perform at most one sign-in per attempt."""
    key = credentials.account_key()
    saved = load_session(session_file)
    if (
        saved is not None
        and saved.school == credentials.school
        and saved.account_key == key
        and saved.expires_at > clock()
    ):
        try:
            if verify_saved:
                verify(saved)
            return Attempt("ready", max(30, ceil((saved.expires_at - clock()).total_seconds())))
        except MagisterProblem as error:
            if error.status != "auth_required":
                raise
            session_file.unlink(missing_ok=True)

    session = login(
        credentials.school, credentials.username, credentials.password, credentials.one_time_code
    )
    verify(session)
    if session.school != credentials.school or session.expires_at <= clock():
        raise MagisterProblem("auth_required")
    save_session(session_file, replace(session, account_key=key))
    return Attempt("ready", max(30, ceil((session.expires_at - clock()).total_seconds())))


def _run_attempt() -> Attempt:
    try:
        credentials = Credentials.from_env(os.environ)
        state = Path(os.environ.get("MAGISTER_STATE_DIR", ".state"))
        _private_directory(state)
        store = Store(state / "cache.sqlite3")
        return refresh_magister(store, state / "magister-session.json", credentials)
    except MagisterProblem as error:
        if error.status == "unsupported":
            return Attempt("protocol_error")
        if error.status in ("unavailable", "rate_limited", "auth_required"):
            return Attempt(error.status, error.retry_after_seconds or 0)
        return Attempt("configuration_error")
    except (OSError, ValueError):
        return Attempt("configuration_error")


def refresh_magister(
    store: Store,
    session_file: Path,
    credentials: Credentials,
    *,
    source_factory: Callable[[MagisterSession, bytes], MagisterSource] = MagisterSource,
    login: Callable[[str, str, str, Callable[[], str]], MagisterSession] = sign_in,
) -> Attempt:
    source: MagisterSource | None = None

    def discover(session: MagisterSession) -> None:
        nonlocal source
        source = source_factory(session, store.identity_key())
        try:
            children = source.discover_children()
        except MagisterProblem as error:
            if error.status in ("auth_required", "permission_denied"):
                store.set_source_state("reauthentication_required")
            raise
        store.update_directory(
            {child.student_id: child.label for child in children},
            session.expires_at,
            account_key=credentials.account_key(),
        )

    try:
        session_result = ensure_session(
            session_file,
            credentials,
            verify_saved=True,
            login=login,
            verify=discover,
            clock=store.clock,
        )
    except MagisterProblem as error:
        if error.status == "permission_denied":
            raise MagisterProblem("auth_required") from None
        raise
    assert source is not None
    revision, start, end, scope = store.collection_plan()

    def current() -> bool:
        return store.collection_current(revision)

    for student, categories in scope.items():
        if not current():
            break
        snapshots = source.snapshot(
            student, categories, start, end, collection=scope, authorize=current
        )
        if any(section.status == "auth_required" for section in snapshots.values()):
            store.set_source_state("reauthentication_required")
            return Attempt("auth_required")
        store.store_acquisition(revision, student, start, end, snapshots)
        delayed = [
            section.retry_after_seconds or 0
            for section in snapshots.values()
            if section.status == "rate_limited"
        ]
        if delayed:
            return Attempt("rate_limited", max(delayed))
    store.finish_refresh()
    return Attempt("ready", min(SYNC_INTERVAL_SECONDS, session_result.seconds))


async def _attempt() -> Attempt:
    process = await asyncio.create_subprocess_exec(
        sys.executable,
        "-m",
        __name__,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
        limit=256,
    )
    assert process.stdout is not None
    try:
        async with asyncio.timeout(80):
            line = await process.stdout.readline()
            if await process.wait() != 0:
                return Attempt("configuration_error")
        status, seconds = json.loads(line)
        if status in {"ready", *FAILURES} and type(seconds) is int and seconds >= 0:
            return Attempt(status, seconds)
        return Attempt("configuration_error")
    except TimeoutError:
        return Attempt("unavailable")
    except (TypeError, ValueError):
        return Attempt("configuration_error")
    finally:
        if process.returncode is None:
            with suppress(ProcessLookupError):
                process.kill()
            await process.wait()


async def maintain(store: Store, refresh: asyncio.Event) -> None:
    """Sleep until expiry, back off on temporary failures, and stop on rejection."""
    backoff = 60
    loop = asyncio.get_running_loop()
    while True:
        refresh.clear()
        started = loop.time()
        try:
            result = await _attempt()
        except OSError:
            result = Attempt("configuration_error")
        if result.status == "ready":
            LOG.info("Magister account session ready.")
            backoff = 60
            with suppress(TimeoutError):
                await asyncio.wait_for(refresh.wait(), timeout=result.seconds)
                await asyncio.sleep(max(0, 30 - (loop.time() - started)))
        else:
            LOG.warning(FAILURES[result.status])
            if result.status == "auth_required":
                await asyncio.to_thread(store.set_source_state, "reauthentication_required")
                return
            if result.status == "configuration_error":
                await asyncio.to_thread(store.set_source_state, "unconfigured")
                return
            if result.status == "protocol_error":
                await asyncio.to_thread(store.set_source_state, "degraded")
                return
            await asyncio.to_thread(store.set_source_state, "degraded")
            await asyncio.sleep(max(backoff, result.seconds))
            backoff = min(backoff * 2, 900)


if __name__ == "__main__":
    result = _run_attempt()
    print(json.dumps([result.status, result.seconds]))
