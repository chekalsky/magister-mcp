"""Private storage for a provisioned Magister access session."""

from __future__ import annotations

import json
import os
import re
import stat
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from tempfile import NamedTemporaryFile

_SCHOOL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_TOKEN = re.compile(r"[A-Za-z0-9._~+/-]{1,8192}={0,2}")
_MAX_BYTES = 16_384


def school_host(school: str) -> str:
    if not isinstance(school, str) or not _SCHOOL.fullmatch(school) or school == "accounts":
        raise ValueError("Invalid Magister school label")
    return f"{school}.magister.net"


@dataclass(frozen=True)
class MagisterSession:
    school: str
    access_token: str = field(repr=False)
    expires_at: datetime
    account_key: str | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        school_host(self.school)
        if not isinstance(self.access_token, str) or not _TOKEN.fullmatch(self.access_token):
            raise ValueError("Invalid Magister access token format")
        if self.expires_at.utcoffset() is None:
            raise ValueError("Magister session expiry needs a time zone")
        if self.account_key is not None and (
            not isinstance(self.account_key, str)
            or not re.fullmatch(r"[a-f0-9]{64}", self.account_key)
        ):
            raise ValueError("Invalid Magister session account binding")


def _private_directory(path: Path) -> None:
    info = path.stat(follow_symlinks=False)
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.getuid()
        or stat.S_IMODE(info.st_mode) != 0o700
    ):
        raise ValueError("Magister sessions need an owner-only directory")


def load_session(path: Path) -> MagisterSession | None:
    try:
        _private_directory(path.parent)
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    except OSError:
        raise ValueError("Cannot open Magister session safely") from None
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or stat.S_IMODE(info.st_mode) != 0o600
        ):
            raise ValueError("Magister session needs an owner-only file")
        data = stream.read(_MAX_BYTES + 1)
    if len(data) > _MAX_BYTES:
        raise ValueError("Magister session file is too large")
    try:
        contents = json.loads(data)
        return MagisterSession(
            contents["school"],
            contents["access_token"],
            datetime.fromisoformat(contents["expires_at"]),
            contents.get("account_key"),
        )
    except (KeyError, TypeError, ValueError):
        raise ValueError("Invalid Magister session file") from None


def save_session(path: Path, session: MagisterSession) -> None:
    _private_directory(path.parent)
    temporary: Path | None = None
    try:
        with NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=path.parent, delete=False
        ) as stream:
            temporary = Path(stream.name)
            json.dump(
                {
                    "school": session.school,
                    "access_token": session.access_token,
                    "expires_at": session.expires_at.astimezone(UTC).isoformat(),
                    "account_key": session.account_key,
                },
                stream,
            )
            stream.flush()
            os.fsync(stream.fileno())
        temporary.replace(path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
