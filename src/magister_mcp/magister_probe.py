"""One-shot local check of the provisioned Magister account session."""

from __future__ import annotations

import argparse
import getpass
import secrets
import signal
import sys
import warnings
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from types import FrameType
from urllib.request import OpenerDirector

from .magister_session import _private_directory, load_session, save_session, school_host
from .magister_source import MagisterProblem, MagisterSource, sign_in

TIME_LIMIT_SECONDS = 15


class _DeadlineReached(Exception):
    pass


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _timeout(_signum: int, _frame: FrameType | None) -> None:
    raise _DeadlineReached


def _read_secret(prompt: str) -> str:
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        return getpass.getpass(prompt)


def check(
    session_file: Path,
    *,
    connect: bool = False,
    opener: OpenerDirector | None = None,
    clock: Callable[[], datetime] = _utcnow,
) -> tuple[int, str]:
    try:
        session = load_session(session_file)
    except (OSError, ValueError):
        return 2, "Session file invalid or unreadable."
    if session is None:
        return 2, "Session file missing."
    if clock() >= session.expires_at:
        return 2, "Session expired."
    if not connect:
        return 0, "Session file preflight passed. No request made."

    try:
        MagisterSource(session, secrets.token_bytes(32), opener=opener, clock=clock).check_account()
    except MagisterProblem as error:
        return 1, f"Magister account check failed ({error.status})."
    return 0, "Magister account check passed."


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--session-file", type=Path, required=True, help="Local session file")
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument(
        "--connect", action="store_true", help="Make one read-only account request"
    )
    actions.add_argument("--sign-in", metavar="SCHOOL", help="Sign in and save a verified session")
    options = parser.parse_args()
    if options.sign_in:
        if not sys.stdin.isatty():
            print("Magister sign-in requires a private interactive terminal.")
            return 2
        try:
            school_host(options.sign_in)
            _private_directory(options.session_file.parent)
        except (OSError, ValueError):
            print("Use a valid school label and an existing owner-only session directory.")
            return 2
        try:
            username = _read_secret("Magister username: ").strip()
            password = _read_secret("Magister password: ")
        except (EOFError, KeyboardInterrupt, getpass.GetPassWarning):
            print("Magister sign-in cancelled or terminal input unavailable.")
            return 2
    previous = signal.signal(signal.SIGALRM, _timeout)
    signal.alarm(75 if options.sign_in else TIME_LIMIT_SECONDS)
    try:
        if options.sign_in:
            session = sign_in(
                options.sign_in,
                username,
                password,
                lambda: _read_secret("Magister one-time code: ").strip(),
            )
            MagisterSource(session, secrets.token_bytes(32)).check_account()
            save_session(options.session_file, session)
            code, message = 0, "Magister account check passed. Session saved."
        else:
            code, message = check(options.session_file, connect=options.connect)
    except _DeadlineReached:
        code, message = 1, "Magister account check timed out."
    except MagisterProblem as error:
        code, message = 1, f"Magister sign-in or account check failed ({error.status})."
    except (EOFError, KeyboardInterrupt, getpass.GetPassWarning):
        code, message = 2, "Magister sign-in cancelled or terminal input unavailable."
    except Exception:
        code, message = 1, "Magister account check failed (unexpected_error)."
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)
    print(message)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
