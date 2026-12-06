"""Scoped local cache, policy and educational queries."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, date, datetime, time, timedelta
from math import isfinite
from pathlib import Path
from typing import Any, Literal, TypedDict
from uuid import uuid4
from zoneinfo import ZoneInfo

CATEGORIES = (
    "schedule",
    "homework",
    "tests",
    "assignments",
    "grades",
    "study_guides",
    "attendance",
)
TIMEZONE = ZoneInfo("Europe/Amsterdam")
SYNC_INTERVAL_SECONDS = 900
MAX_AGE_SECONDS = 86_400
MAX_PAGE_SIZE = 200
MAX_PAGE_BYTES = 48_000
MAX_DATE_DAYS = 31
CALENDAR_CATEGORIES = ("schedule", "homework", "tests")
ASSIGNMENT_STATUSES = ("open", "submitted", "graded", "closed", "unknown")
CATEGORY_FIELDS = {
    "schedule": ("starts_at", "ends_at", "title", "status"),
    "homework": ("due_at", "title", "completed"),
    "tests": ("due_at", "title", "kind", "description"),
    "assignments": ("due_at", "title", "status"),
    "grades": ("period", "grade", "scale_max", "weight"),
    "study_guides": ("period", "title", "description"),
    "attendance": ("status",),
}

SCHEMA = """
CREATE TABLE config (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    policy_revision INTEGER NOT NULL,
    retention_days INTEGER NOT NULL,
    cursor_key BLOB NOT NULL,
    last_run_at TEXT,
    source_state TEXT NOT NULL DEFAULT 'unconfigured',
    session_valid_until TEXT,
    connection_account TEXT
);
CREATE TABLE students (
    id TEXT PRIMARY KEY,
    source_id TEXT NOT NULL UNIQUE,
    label TEXT NOT NULL
);
CREATE TABLE scope (
    student_id TEXT NOT NULL REFERENCES students(id),
    category TEXT NOT NULL,
    collect INTEGER NOT NULL,
    disclose INTEGER NOT NULL,
    PRIMARY KEY (student_id, category)
);
CREATE TABLE sections (
    student_id TEXT NOT NULL REFERENCES students(id),
    category TEXT NOT NULL,
    status TEXT NOT NULL,
    attempted_at TEXT NOT NULL,
    succeeded_at TEXT,
    coverage_from TEXT,
    coverage_to TEXT,
    generation INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (student_id, category)
);
CREATE TABLE records (
    student_id TEXT NOT NULL REFERENCES students(id),
    category TEXT NOT NULL,
    id TEXT NOT NULL,
    date TEXT NOT NULL,
    payload TEXT NOT NULL,
    PRIMARY KEY (student_id, category, id)
);
CREATE INDEX record_window ON records (student_id, category, date, id);
CREATE TABLE changes (
    id TEXT PRIMARY KEY,
    student_id TEXT NOT NULL REFERENCES students(id),
    category TEXT NOT NULL,
    record_id TEXT NOT NULL,
    date TEXT NOT NULL,
    kind TEXT NOT NULL,
    observed_at TEXT NOT NULL
);
CREATE INDEX changes_scope ON changes (student_id, observed_at, id);
"""

Scalar = str | int | float | bool | None
Record = dict[str, Scalar]
SectionStatus = Literal[
    "ok",
    "denied",
    "invalid_input",
    "partial",
    "unsupported",
    "permission_denied",
    "auth_required",
    "rate_limited",
    "unavailable",
    "malformed",
]


class Result(TypedDict):
    schema_version: str
    status: str
    data: list[Record] | None
    meta: dict[str, Any]


def _now() -> datetime:
    return datetime.now(UTC)


def _instant(value: datetime) -> str:
    return value.astimezone(UTC).isoformat()


def _json(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _result(status: str, now: datetime, data: list[Record] | None = None, **meta: Any) -> Result:
    return {
        "schema_version": "1",
        "status": status,
        "data": data,
        "meta": {"source": "magister", "generated_at": _instant(now), **meta},
    }


@dataclass(frozen=True)
class Snapshot:
    status: SectionStatus
    records: Sequence[Record] = ()
    retry_after_seconds: int | None = None
    coverage: tuple[date, date] | None = None


@dataclass(frozen=True)
class _PageCursor:
    scope: str
    position: list[str]
    expires: int
    ceiling: str | None = None


def _encode_cursor(key: bytes, cursor: _PageCursor) -> str:
    body = _json([cursor.scope, cursor.position, cursor.expires, cursor.ceiling]).encode()
    encoded = base64.urlsafe_b64encode(body).decode()
    return f"{encoded}.{hmac.digest(key, body, 'sha256').hex()}"


def _decode_cursor(token: str, key: bytes, scope: str, now: datetime) -> _PageCursor | None:
    if len(token) > 1024:
        return None
    try:
        encoded, signature = token.split(".", 1)
        body = base64.b64decode(encoded, altchars=b"-_", validate=True)
        if not hmac.compare_digest(
            signature.encode(), hmac.digest(key, body, "sha256").hex().encode()
        ):
            return None
        cursor = _PageCursor(*json.loads(body))
    except (ValueError, TypeError):
        return None
    if cursor.scope != scope or cursor.expires <= int(now.timestamp()):
        return None
    return cursor


def _scope_digest(*parts: object) -> str:
    return hashlib.sha256(_json(parts).encode()).hexdigest()


def _new_cursor(
    scope: str, position: list[str], now: datetime, ceiling: str | None = None
) -> _PageCursor:
    return _PageCursor(scope, position, int(now.timestamp()) + 600, ceiling)


def _page_size_ok(limit: int) -> bool:
    return 1 <= limit <= MAX_PAGE_SIZE


def _retention_start(today: date, days: int) -> date:
    return today - timedelta(days=days - 1)


def _coverage(start: date, end: date, complete: bool) -> dict[str, str | bool]:
    return {
        "from": start.isoformat(),
        "to_exclusive": end.isoformat(),
        "timezone": TIMEZONE.key,
        "complete": complete,
    }


class Store:
    def __init__(
        self,
        path: Path,
        *,
        clock: Callable[[], datetime] = _now,
        categories: tuple[str, ...] | None = None,
    ):
        self.path = path
        self.clock = clock
        self.categories = CATEGORIES if categories is None else categories
        self.calendar_categories = CALENDAR_CATEGORIES if categories is None else ()
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            pass
        else:
            os.close(descriptor)
        with self._transaction(write=True) as db:
            version = int(db.execute("PRAGMA user_version").fetchone()[0])
            if version == 5:
                return
            if version == 1:
                # The previous release populated this database with invented records.
                for table in ("scope", "records", "sections", "changes", "students"):
                    db.execute(f"DELETE FROM {table}")
                db.execute(
                    "ALTER TABLE config ADD source_state TEXT NOT NULL DEFAULT 'unconfigured'"
                )
                db.execute("ALTER TABLE config ADD session_valid_until TEXT")
                db.execute(
                    "UPDATE config SET last_run_at = NULL, policy_revision = policy_revision + 1"
                )
            elif version == 0:
                for statement in SCHEMA.strip().rstrip(";").split(";"):
                    db.execute(statement)
                db.execute(
                    """INSERT INTO config (singleton, policy_revision, retention_days, cursor_key)
                       VALUES (1, 0, 30, ?)""",
                    (secrets.token_bytes(32),),
                )
            elif version not in (2, 3, 4):
                raise RuntimeError("Unsupported database schema version")
            if version in (1, 2):
                db.execute("ALTER TABLE config ADD connection_account TEXT")
            if version != 0:
                config = self._config(db)
                # The first directory import used revision 1. Keep explicitly edited scopes.
                if (
                    version > 1
                    and config["policy_revision"] == 1
                    and not config["external_enabled"]
                    and not db.execute("SELECT 1 FROM scope WHERE disclose = 1 LIMIT 1").fetchone()
                ):
                    db.execute("UPDATE scope SET disclose = collect")
                    db.execute("UPDATE config SET policy_revision = policy_revision + 1")
                db.execute("ALTER TABLE config DROP COLUMN external_enabled")
            db.execute("PRAGMA user_version = 5")

    @contextmanager
    def _transaction(self, *, write: bool = False) -> Iterator[sqlite3.Connection]:
        db = sqlite3.connect(self.path, isolation_level=None, timeout=5)
        db.row_factory = sqlite3.Row
        try:
            db.execute("PRAGMA foreign_keys = ON")
            db.execute("PRAGMA secure_delete = ON")
            db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    @staticmethod
    def _config(db: sqlite3.Connection) -> sqlite3.Row:
        config: sqlite3.Row = db.execute("SELECT * FROM config WHERE singleton = 1").fetchone()
        return config

    def identity_key(self) -> bytes:
        with self._transaction() as db:
            return hmac.digest(
                self._config(db)["cursor_key"], b"magister student identity", "sha256"
            )

    def update_directory(
        self, profiles: dict[str, str], expires_at: datetime, *, account_key: str | None = None
    ) -> None:
        with self._transaction(write=True) as db:
            existing = dict(db.execute("SELECT id, label FROM students"))
            previous_account = self._config(db)["connection_account"]
            account_changed = (
                previous_account is not None
                and account_key is not None
                and previous_account != account_key
            )
            if account_changed:
                # Account replacement removes that household's cache and approvals.
                for table in ("scope", "records", "sections", "changes", "students"):
                    db.execute(f"DELETE FROM {table}")
                db.execute("UPDATE config SET last_run_at = NULL")
                existing = {}
            for student_id in existing.keys() - profiles.keys():
                for table in ("scope", "records", "sections", "changes"):
                    db.execute(f"DELETE FROM {table} WHERE student_id = ?", (student_id,))
                db.execute("DELETE FROM students WHERE id = ?", (student_id,))
            db.executemany(
                """INSERT INTO students VALUES (?, ?, ?)
                   ON CONFLICT(id) DO UPDATE SET label = excluded.label""",
                [(student_id, student_id, label) for student_id, label in profiles.items()],
            )
            enroll = bool(
                account_key
                and profiles
                and (account_changed or (previous_account is None and not existing))
            )
            if enroll:
                # Keep independent sources opt-in for both collection and sharing.
                db.executemany(
                    "INSERT INTO scope VALUES (?, ?, 1, 1)",
                    [
                        (student, category)
                        for student in profiles
                        for category in self.calendar_categories or self.categories
                    ],
                )
            db.execute(
                """UPDATE config SET source_state = 'connected', session_valid_until = ?,
                   connection_account = ?, policy_revision = policy_revision + ?""",
                (
                    _instant(expires_at),
                    account_key if profiles or account_changed else previous_account,
                    int(account_changed or existing != profiles),
                ),
            )

    def set_source_state(
        self, state: Literal["unconfigured", "degraded", "reauthentication_required"]
    ) -> None:
        with self._transaction(write=True) as db:
            db.execute(
                """UPDATE config SET source_state = ?,
                   session_valid_until = CASE WHEN ? = 'degraded' THEN session_valid_until END""",
                (state, state),
            )

    def collection_plan(self) -> tuple[int, date, date, dict[str, set[str]]]:
        today = self.clock().astimezone(TIMEZONE).date()
        with self._transaction() as db:
            config = self._config(db)
            start = max(
                today - timedelta(days=7), _retention_start(today, config["retention_days"])
            )
            scope: dict[str, set[str]] = {}
            for row in db.execute("SELECT student_id, category FROM scope WHERE collect = 1"):
                scope.setdefault(row["student_id"], set()).add(row["category"])
            return config["policy_revision"], start, today + timedelta(days=24), scope

    def collection_current(self, revision: int) -> bool:
        with self._transaction() as db:
            config = self._config(db)
            return (
                config["policy_revision"] == revision
                and config["source_state"] == "connected"
                and self._session_valid(config)
            )

    def store_acquisition(
        self, revision: int, student_id: str, start: date, end: date, snapshots: dict[str, Snapshot]
    ) -> None:
        now = self.clock()
        with self._transaction(write=True) as db:
            config = self._config(db)
            if (
                config["policy_revision"] != revision
                or config["source_state"] != "connected"
                or not self._session_valid(config)
            ):
                return
            approved = {
                row["category"]
                for row in db.execute(
                    "SELECT category FROM scope WHERE student_id = ? AND collect = 1", (student_id,)
                )
            }
            retained_from = _retention_start(
                now.astimezone(TIMEZONE).date(), config["retention_days"]
            )
            for category in approved & snapshots.keys():
                self._promote(
                    db,
                    student_id,
                    category,
                    start,
                    end,
                    now,
                    snapshots[category],
                    retained_from=retained_from,
                )

    def finish_refresh(self) -> None:
        now = self.clock()
        with self._transaction(write=True) as db:
            config = self._config(db)
            self._clean(db, now, config["retention_days"])
            db.execute("UPDATE config SET last_run_at = ?", (_instant(now),))

    def _session_valid(self, config: sqlite3.Row) -> bool:
        expires = config["session_valid_until"]
        return bool(expires and self.clock() < datetime.fromisoformat(expires))

    def _mcp_session_available(self, db: sqlite3.Connection) -> bool:
        config = self._config(db)
        return config["source_state"] in ("connected", "degraded") and self._session_valid(config)

    @staticmethod
    def _clean(db: sqlite3.Connection, now: datetime, retention_days: int) -> None:
        cutoff = _retention_start(now.astimezone(TIMEZONE).date(), retention_days)
        db.execute("DELETE FROM records WHERE date < ?", (cutoff.isoformat(),))
        db.execute(
            "DELETE FROM changes WHERE observed_at < ?",
            (_instant(_change_cutoff(now, retention_days)),),
        )

    def admin_state(self) -> dict[str, Any]:
        with self._transaction() as db:
            config = self._config(db)
            profiles = []
            for student in db.execute("SELECT id, label FROM students ORDER BY label"):
                scopes = list(
                    db.execute(
                        "SELECT * FROM scope WHERE student_id = ? ORDER BY category",
                        (student["id"],),
                    )
                )
                profiles.append(
                    {
                        "student_id": student["id"],
                        "label": student["label"],
                        "collect": [scope["category"] for scope in scopes if scope["collect"]],
                        "disclose": [scope["category"] for scope in scopes if scope["disclose"]],
                    }
                )
            sections = [
                {
                    "student_id": row["student_id"],
                    "category": row["category"],
                    "status": row["status"],
                    "last_successful_sync_at": row["succeeded_at"],
                    "last_attempt_at": row["attempted_at"],
                    "coverage_from": row["coverage_from"],
                    "coverage_to": row["coverage_to"],
                    "record_count": row["record_count"],
                }
                for row in db.execute("""
                    SELECT sections.*,
                      (SELECT COUNT(*) FROM records WHERE records.student_id = sections.student_id
                       AND records.category = sections.category) AS record_count
                    FROM sections ORDER BY student_id, category
                """)
            ]
            last_run = config["last_run_at"]
            today = self.clock().astimezone(TIMEZONE).date()
            preview = (
                [
                    dict(row)
                    for row in db.execute(
                        """
                    SELECT students.label, records.category, records.date,
                        json_extract(records.payload, '$.subject') AS subject,
                        json_extract(records.payload, '$.title') AS title
                    FROM records JOIN students ON students.id = records.student_id
                    JOIN scope ON scope.student_id = records.student_id AND scope.category = records.category
                    JOIN sections ON sections.student_id = records.student_id AND sections.category = records.category
                    WHERE scope.collect = 1 AND records.date >= ? AND records.date < ?
                    AND sections.status IN ('ok', 'partial')
                    ORDER BY records.date, students.label, records.category, records.id LIMIT 15
                """,
                        (today.isoformat(), (today + timedelta(days=7)).isoformat()),
                    )
                ]
                if self._session_valid(config)
                else []
            )
            return {
                "source_state": config["source_state"],
                "policy_revision": config["policy_revision"],
                "retention_days": config["retention_days"],
                "students": profiles,
                "sections": sections,
                "preview": preview,
                "next_sync_at": (
                    _instant(
                        datetime.fromisoformat(last_run) + timedelta(seconds=SYNC_INTERVAL_SECONDS)
                    )
                    if last_run
                    else None
                ),
            }

    def set_policy(
        self,
        collection: dict[str, set[str]],
        disclosure: dict[str, set[str]],
        retention_days: int,
        expected_revision: int | None = None,
    ) -> None:
        if not 1 <= retention_days <= 365:
            raise ValueError("Retention must be between 1 and 365 days.")
        calendar = set(self.calendar_categories)
        if any(
            calendar & categories and not calendar <= categories
            for categories in collection.values()
        ):
            raise ValueError("Magister collects calendar categories together.")
        with self._transaction(write=True) as db:
            config = self._config(db)
            if expected_revision is not None and config["policy_revision"] != expected_revision:
                raise ValueError("Settings changed. Reload and try again.")
            students = {row["id"] for row in db.execute("SELECT id FROM students")}
            for mapping in (collection, disclosure):
                if not mapping.keys() <= students or any(
                    not categories <= set(self.categories) for categories in mapping.values()
                ):
                    raise ValueError("Unknown student or category.")
            requested_scope: set[tuple[str, str, bool, bool]] = set()
            for student in students:
                collect = collection.get(student, set())
                disclose = disclosure.get(student, set())
                requested_scope.update(
                    (student, category, category in collect, category in disclose)
                    for category in collect | disclose
                )
            current_scope = {
                tuple(row)
                for row in db.execute("SELECT student_id, category, collect, disclose FROM scope")
            }
            if config["retention_days"] == retention_days and current_scope == requested_scope:
                return
            db.execute("DELETE FROM scope")
            db.executemany("INSERT INTO scope VALUES (?, ?, ?, ?)", requested_scope)
            db.execute(
                """UPDATE config SET retention_days = ?,
                   policy_revision = policy_revision + 1""",
                (retention_days,),
            )
            self._clean(db, self.clock(), retention_days)

    def purge(self, student_id: str | None = None, category: str | None = None) -> None:
        if category is not None and category not in CATEGORIES:
            raise ValueError("Unknown category.")
        filters = {"student_id": student_id, "category": category}
        values = tuple(value for value in filters.values() if value is not None)
        predicate = " AND ".join(
            f"{key} = ?" for key, value in filters.items() if value is not None
        )
        with self._transaction(write=True) as db:
            if (
                student_id is not None
                and not db.execute("SELECT 1 FROM students WHERE id = ?", (student_id,)).fetchone()
            ):
                raise ValueError("Unknown student.")
            for table in ("scope", "records", "sections", "changes"):
                clause = f" WHERE {predicate}" if predicate else ""
                db.execute(f"DELETE FROM {table}{clause}", values)
            db.execute("UPDATE config SET policy_revision = policy_revision + 1")
            if student_id is None and category is None:
                db.execute("UPDATE config SET last_run_at = NULL")

    @staticmethod
    def _promote(
        db: sqlite3.Connection,
        student_id: str,
        category: str,
        start: date,
        end: date,
        now: datetime,
        snapshot: Snapshot,
        *,
        retained_from: date | None = None,
    ) -> None:
        scope = (student_id, category)
        now_text = _instant(now)
        previous = db.execute(
            "SELECT * FROM sections WHERE student_id = ? AND category = ?", scope
        ).fetchone()
        db.execute(
            """INSERT INTO sections (student_id, category, status, attempted_at) VALUES (?, ?, ?, ?)
               ON CONFLICT(student_id, category) DO UPDATE SET
               status = excluded.status, attempted_at = excluded.attempted_at""",
            (*scope, snapshot.status, now_text),
        )
        if snapshot.status != "ok":
            return

        records: dict[str, tuple[str, str]] = {}
        try:
            if snapshot.coverage is not None:
                start, end = snapshot.coverage
            if not start < end:
                raise ValueError
            first_retained = max(start, retained_from) if retained_from is not None else start
            if first_retained >= end:
                raise ValueError
            cutoff = first_retained.isoformat()
            if len(snapshot.records) > 400:
                raise ValueError
            for record in snapshot.records:
                record_id, day, payload = _normalize(category, record, start, end)
                if day < cutoff:
                    continue
                if record_id in records:
                    raise ValueError
                records[record_id] = (day, payload)
        except (KeyError, ValueError):
            db.execute(
                "UPDATE sections SET status = 'malformed' WHERE student_id = ? AND category = ?",
                scope,
            )
            return
        start = first_retained

        for existing in db.execute(
            "SELECT id, date, payload FROM records WHERE student_id = ? AND category = ?", scope
        ).fetchall():
            record_id, old_day, old_payload = existing
            fresh = records.pop(record_id, None)
            if fresh is None:
                if start.isoformat() <= old_day < end.isoformat():
                    db.execute(
                        "DELETE FROM records WHERE student_id = ? AND category = ? AND id = ?",
                        (*scope, record_id),
                    )
                    _add_change(db, scope, record_id, old_day, "removed", now_text)
                continue
            new_day, new_payload = fresh
            if new_payload != old_payload:
                db.execute(
                    "UPDATE records SET date = ?, payload = ? WHERE student_id = ? AND category = ? AND id = ?",
                    (new_day, new_payload, *scope, record_id),
                )
                _add_change(db, scope, record_id, new_day, "updated", now_text)

        for record_id, (day, payload) in records.items():
            db.execute(
                "INSERT INTO records VALUES (?, ?, ?, ?, ?)", (*scope, record_id, day, payload)
            )
            if (
                previous
                and previous["succeeded_at"]
                and previous["coverage_from"] <= day < previous["coverage_to"]
            ):
                _add_change(db, scope, record_id, day, "created", now_text)

        db.execute(
            """UPDATE sections SET succeeded_at = ?, coverage_from = ?, coverage_to = ?,
               generation = generation + 1 WHERE student_id = ? AND category = ?""",
            (now_text, start.isoformat(), end.isoformat(), *scope),
        )

    def _allowed(self, db: sqlite3.Connection, student_id: str) -> set[str]:
        if not self._mcp_session_available(db):
            return set()
        return {
            row["category"]
            for row in db.execute(
                "SELECT category FROM scope WHERE student_id = ? AND collect = 1 AND disclose = 1",
                (student_id,),
            )
        }

    def list_students(self) -> Result:
        now = self.clock()
        with self._transaction() as db:
            if not self._mcp_session_available(db):
                return _result("denied", now)
            profiles: list[Record] = [
                {"student_id": row["id"], "label": row["label"]}
                for row in db.execute("""
                    SELECT s.id, s.label FROM students AS s WHERE EXISTS (
                        SELECT 1 FROM scope AS p
                        WHERE p.student_id = s.id AND p.collect = 1 AND p.disclose = 1
                    ) ORDER BY s.label
                """)
            ]
        return _result("ok", now, profiles)

    def connection_status(self, student_id: str | None = None) -> Result:
        now = self.clock()
        with self._transaction() as db:
            if not self._mcp_session_available(db):
                return _result("denied", now)
            if student_id is None:
                if not db.execute(
                    "SELECT 1 FROM scope WHERE collect = 1 AND disclose = 1 LIMIT 1"
                ).fetchone():
                    return _result("denied", now)
                return _result("ok", now, [], connection_state=self._config(db)["source_state"])
            allowed = self._allowed(db, student_id)
            if not allowed:
                return _result("denied", now)
            sections = []
            for category in sorted(allowed):
                status, _, meta = self._section(db, student_id, category, now)
                sections.append(
                    {
                        "category": category,
                        "status": status,
                        "last_successful_sync_at": meta.get("last_successful_sync_at"),
                        "freshness": meta.get("freshness", "never"),
                    }
                )
            states = {section["status"] for section in sections}
            state = "connected"
            if "auth_required" in states:
                state = "reauthentication_required"
            elif states - {"ok", "cache_miss"}:
                state = "degraded"
            return _result("ok", now, sections, student_id=student_id, connection_state=state)

    @staticmethod
    def _section(
        db: sqlite3.Connection, student_id: str, category: str, now: datetime
    ) -> tuple[str, sqlite3.Row | None, dict[str, Any]]:
        row = db.execute(
            "SELECT * FROM sections WHERE student_id = ? AND category = ?", (student_id, category)
        ).fetchone()
        meta: dict[str, Any] = {
            "last_successful_sync_at": None,
            "cache_age_seconds": None,
            "freshness": "never",
        }
        if row is None:
            return "cache_miss", None, meta
        status = row["status"]
        if row["succeeded_at"] is None:
            return status, None, meta

        age = max(0, int((now - datetime.fromisoformat(row["succeeded_at"])).total_seconds()))
        meta.update(
            last_successful_sync_at=row["succeeded_at"],
            cache_age_seconds=age,
            freshness="stale" if age > MAX_AGE_SECONDS else "fresh",
        )
        if status in (
            "denied",
            "invalid_input",
            "unsupported",
            "permission_denied",
            "auth_required",
        ):
            return status, None, meta
        if age > MAX_AGE_SECONDS:
            return "stale", None, meta
        if status != "ok":
            meta["warnings"] = [f"Latest synchronization outcome: {status}."]
        return status, row, meta

    def query(
        self,
        student_id: str,
        category: str,
        *,
        start: date | None = None,
        end: date | None = None,
        subject: str | None = None,
        period: str | None = None,
        completion: str | None = None,
        assignment_status: str | None = None,
        limit: int = 50,
        cursor: str | None = None,
    ) -> Result:
        now = self.clock()
        with self._transaction() as db:
            if category not in self._allowed(db, student_id):
                return _result("denied", now)
            if (
                not _page_size_ok(limit)
                or (subject is not None and not 1 <= len(subject.strip()) <= 80)
                or (
                    period is not None
                    and (
                        category not in ("grades", "study_guides")
                        or not 1 <= len(period.strip()) <= 40
                    )
                )
                or (
                    completion is not None
                    and (
                        category != "homework"
                        or completion not in ("completed", "incomplete", "unknown")
                    )
                )
                or (
                    assignment_status is not None
                    and (category != "assignments" or assignment_status not in ASSIGNMENT_STATUSES)
                )
            ):
                return _result("invalid_input", now)
            if (start is None) != (end is None):
                return _result("invalid_input", now)
            if start is None and category not in ("grades", "study_guides"):
                today = now.astimezone(TIMEZONE).date()
                start = today - timedelta(days=6) if category == "attendance" else today
                end = start + timedelta(days=7)
            if (
                start is not None
                and end is not None
                and not 1 <= (end - start).days <= MAX_DATE_DAYS
            ):
                return _result("invalid_input", now)

            status, section, meta = self._section(db, student_id, category, now)
            meta["student_id"] = student_id
            if section is None:
                return _result(status, now, **meta)
            config = self._config(db)
            retained = _retention_start(now.astimezone(TIMEZONE).date(), config["retention_days"])
            scope_from = max(date.fromisoformat(section["coverage_from"]), retained)
            scope_to = date.fromisoformat(section["coverage_to"])
            want_from, want_to = start or scope_from, end or scope_to
            available_from, available_to = max(want_from, scope_from), min(want_to, scope_to)
            if available_from >= available_to:
                meta["warnings"] = [
                    *meta.get("warnings", []),
                    "Requested dates fall outside cached coverage.",
                ]
                return _result("partial", now, **meta)
            covered = want_from >= scope_from and want_to <= scope_to
            meta["coverage"] = _coverage(available_from, available_to, covered and status == "ok")

            selected_subject = subject.strip().lower() if subject is not None else None
            selected_period = period.strip().lower() if period is not None else None
            scope = _scope_digest(
                "records",
                student_id,
                category,
                config["policy_revision"],
                section["generation"],
                available_from.isoformat(),
                available_to.isoformat(),
                want_from.isoformat(),
                want_to.isoformat(),
                selected_subject,
                selected_period,
                completion,
                assignment_status,
                limit,
            )
            previous = (
                _decode_cursor(cursor, config["cursor_key"], scope, now)
                if cursor is not None
                else None
            )
            if cursor is not None and (previous is None or len(previous.position) != 2):
                return _result("reset_required", now)
            last_date, last_id = previous.position if previous else ("", "")
            filters = [
                "student_id = ?",
                "category = ?",
                "date >= ?",
                "date < ?",
                "(date, id) > (?, ?)",
            ]
            params: list[str | int] = [
                student_id,
                category,
                available_from.isoformat(),
                available_to.isoformat(),
                last_date,
                last_id,
            ]
            if selected_subject is not None:
                filters.append("lower(json_extract(payload, '$.subject')) = ?")
                params.append(selected_subject)
            if selected_period is not None:
                filters.append("lower(json_extract(payload, '$.period')) = ?")
                params.append(selected_period)
            if completion == "unknown":
                filters.append("json_extract(payload, '$.completed') IS NULL")
            elif completion is not None:
                filters.append("json_extract(payload, '$.completed') = ?")
                params.append(int(completion == "completed"))
            if assignment_status is not None:
                filters.append("json_extract(payload, '$.status') = ?")
                params.append(assignment_status)
            rows = db.execute(
                f"SELECT date, id, payload FROM records WHERE {' AND '.join(filters)} ORDER BY date, id LIMIT ?",
                (*params, limit + 1),
            ).fetchall()
            data, truncated = _read_page([row["payload"] for row in rows], limit)
            token = None
            if truncated and data:
                row = rows[len(data) - 1]
                next_page = _new_cursor(scope, [row["date"], row["id"]], now)
                token = _encode_cursor(config["cursor_key"], next_page)
            meta.update(next_cursor=token, truncated=truncated)
            if status == "partial" or not covered:
                status = "partial"
            elif data or status == "ok":
                status = "ok"
            return _result(status, now, data, **meta)

    def grade_summary(self, student_id: str, *, period: str | None = None) -> Result:
        now = self.clock()
        with self._transaction() as db:
            if "grades" not in self._allowed(db, student_id):
                return _result("denied", now)
            if period is not None and not 1 <= len(period.strip()) <= 40:
                return _result("invalid_input", now)
            status, row, meta = self._section(db, student_id, "grades", now)
            meta["student_id"] = student_id
            if row is None:
                return _result(status, now, **meta)
            config = self._config(db)
            retained = _retention_start(now.astimezone(TIMEZONE).date(), config["retention_days"])
            start = max(retained, date.fromisoformat(row["coverage_from"]))
            end = date.fromisoformat(row["coverage_to"])
            if start >= end:
                return _result("partial", now, **meta)
            meta["coverage"] = _coverage(start, end, status == "ok")
            selected_period = period.strip().lower() if period is not None else None
            records = [
                json.loads(record["payload"])
                for record in db.execute(
                    """
                    SELECT payload FROM records WHERE student_id = ? AND category = 'grades'
                    AND date >= ? AND date < ? AND (? IS NULL OR lower(json_extract(payload, '$.period')) = ?)
                """,
                    (
                        student_id,
                        start.isoformat(),
                        end.isoformat(),
                        selected_period,
                        selected_period,
                    ),
                )
            ]
            if not records:
                return _result("partial" if status == "partial" else "ok", now, [], **meta)
            weighted = [
                grade
                for grade in records
                if grade["grade"] is not None
                and grade["weight"] is not None
                and grade["weight"] > 0
                and grade.get("counts_toward_average") is not False
                and grade["scale_max"] is not None
            ]
            scales = {grade["scale_max"] for grade in weighted}
            included = weighted if len(scales) == 1 else []
            weight = sum(grade["weight"] for grade in included)
            reported: Record = {
                "period": selected_period,
                "provenance": "local_weighted",
                "grade": round(
                    sum(grade["grade"] * grade["weight"] for grade in included) / weight, 2
                )
                if weight
                else None,
                "scale_max": scales.pop() if len(scales) == 1 else None,
                "included": len(included),
                "missing_weight": sum(grade["weight"] is None for grade in records),
                "missing_scale": sum(grade["scale_max"] is None for grade in records),
                "non_numeric": sum(grade["grade"] is None for grade in records),
                "incompatible_scale": len(weighted) - len(included),
            }
            return _result("partial" if status == "partial" else "ok", now, [reported], **meta)

    def changes(
        self,
        student_id: str,
        *,
        categories: Sequence[str] | None = None,
        since: datetime | None = None,
        limit: int = 50,
        cursor: str | None = None,
    ) -> Result:
        now = self.clock()
        with self._transaction() as db:
            allowed = self._allowed(db, student_id)
            if not allowed or (categories is not None and not set(categories) <= allowed):
                return _result("denied", now)
            if (
                not _page_size_ok(limit)
                or (categories is not None and not categories)
                or (since is not None and since.utcoffset() is None)
            ):
                return _result("invalid_input", now)
            chosen = sorted(set(categories) if categories is not None else allowed)
            eligible = []
            warnings = []
            for category in chosen:
                status, available, _ = self._section(db, student_id, category, now)
                if available is not None:
                    eligible.append(category)
                if status != "ok":
                    warnings.append(f"{category}: {status}")
            if not eligible:
                return _result("partial", now, student_id=student_id, warnings=warnings)

            config = self._config(db)
            cutoff = _change_cutoff(now, config["retention_days"])
            if since is None:
                day = now.astimezone(TIMEZONE).date() - timedelta(days=7)
                lower = max(cutoff, datetime.combine(day, time.min, TIMEZONE))
            else:
                lower = since
            if lower < cutoff:
                return _result("reset_required", now)
            if lower > now:
                return _result("invalid_input", now)
            lower_text = _instant(lower)
            scope = _scope_digest(
                "changes",
                student_id,
                config["policy_revision"],
                chosen,
                eligible,
                _instant(since) if since is not None else None,
                limit,
            )
            after_time, after_id = "", ""
            ceiling = _instant(now)
            if cursor is not None:
                page = _decode_cursor(cursor, config["cursor_key"], scope, now)
                if page is None or len(page.position) != 3 or page.ceiling is None:
                    return _result("reset_required", now)
                after_time, after_id, lower_text = page.position
                if datetime.fromisoformat(lower_text) < cutoff:
                    return _result("reset_required", now)
                ceiling = page.ceiling

            placeholders = ",".join("?" for _ in eligible)
            rows = db.execute(
                f"""
                SELECT id, record_id, category, date, kind, observed_at FROM changes
                WHERE student_id = ? AND category IN ({placeholders}) AND observed_at >= ?
                AND (observed_at, id) > (?, ?) AND observed_at <= ?
                ORDER BY observed_at, id LIMIT ?
                """,
                (student_id, *eligible, lower_text, after_time, after_id, ceiling, limit + 1),
            ).fetchall()
            data = [dict(row) for row in rows[:limit]]
            token = None
            truncated = len(rows) > limit
            if truncated:
                past = rows[limit - 1]
                page = _new_cursor(
                    scope, [past["observed_at"], past["id"], lower_text], now, ceiling
                )
                token = _encode_cursor(config["cursor_key"], page)
            return _result(
                "partial" if warnings else "ok",
                now,
                data,
                student_id=student_id,
                next_cursor=token,
                truncated=truncated,
                warnings=warnings,
            )


def _normalize(category: str, record: Record, start: date, end: date) -> tuple[str, str, str]:
    fields = ("id", "date", "subject", *CATEGORY_FIELDS[category])
    allowed = {key: record[key] for key in fields}
    record_id, day, subject = allowed["id"], allowed["date"], allowed["subject"]
    if (
        not isinstance(record_id, str)
        or not 1 <= len(record_id) <= 80
        or not isinstance(day, str)
        or not isinstance(subject, str)
        or not 1 <= len(subject) <= 80
    ):
        raise ValueError("Invalid record")
    record_date = date.fromisoformat(day)
    if not start <= record_date < end or day != record_date.isoformat():
        raise ValueError("Record outside requested coverage")
    for field in ("title", "description", "kind"):
        text = allowed.get(field)
        if field in allowed and (not isinstance(text, str) or len(text) > 1000):
            raise ValueError("Invalid record text")
    for field in ("starts_at", "ends_at", "due_at"):
        if field in allowed:
            value = allowed[field]
            if not isinstance(value, str):
                raise ValueError("Invalid record time")
            instant = datetime.fromisoformat(value)
            if instant.utcoffset() is None:
                raise ValueError("Record time needs an offset")
            allowed[field] = _instant(instant)
    valid_status = {
        "schedule": ("scheduled", "moved", "cancelled"),
        "assignments": ASSIGNMENT_STATUSES,
        "attendance": ("present", "late", "absent"),
    }
    if category in valid_status and allowed["status"] not in valid_status[category]:
        raise ValueError("Invalid record status")
    if (
        category == "homework"
        and allowed["completed"] is not None
        and not isinstance(allowed["completed"], bool)
    ):
        raise ValueError("Invalid completion state")
    if category in ("grades", "study_guides"):
        period = allowed["period"]
        if not isinstance(period, str) or not 1 <= len(period) <= 40:
            raise ValueError("Invalid school period")
    if category == "grades":
        grade, maximum, weight = allowed["grade"], allowed["scale_max"], allowed["weight"]
        mark = record.get("mark")
        if mark is not None:
            if not isinstance(mark, str) or not 1 <= len(mark) <= 24:
                raise ValueError("Invalid grade mark")
            allowed["mark"] = mark
        counts = record.get("counts_toward_average")
        if counts is not None:
            if not isinstance(counts, bool):
                raise ValueError("Invalid grade participation")
            allowed["counts_toward_average"] = counts
        if (grade is None and mark is None) or (
            grade is not None and not _positive_number(grade, allow_zero=True)
        ):
            raise ValueError("Invalid grade")
        if maximum is not None and not _positive_number(maximum):
            raise ValueError("Invalid grade scale")
        if weight is not None and not _positive_number(weight, allow_zero=True):
            raise ValueError("Invalid grade weight")
    return record_id, day, _json(allowed)


def _positive_number(value: Scalar, *, allow_zero: bool = False) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    return (value >= 0 if allow_zero else value > 0) and value <= 1_000_000 and isfinite(value)


def _change_cutoff(now: datetime, retention_days: int) -> datetime:
    day = _retention_start(now.astimezone(TIMEZONE).date(), retention_days)
    return datetime.combine(day, time.min, TIMEZONE)


def _add_change(
    db: sqlite3.Connection,
    scope: tuple[str, str],
    record_id: str,
    day: str,
    kind: str,
    observed: str,
) -> None:
    db.execute(
        """INSERT INTO changes (student_id, category, id, record_id, date, kind, observed_at)
           VALUES (?, ?, ?, ?, ?, ?, ?)""",
        (*scope, uuid4().hex, record_id, day, kind, observed),
    )


def _read_page(payloads: list[str], limit: int) -> tuple[list[Record], bool]:
    data = []
    size = 0
    for payload in payloads[:limit]:
        size += len(payload.encode()) + 1
        if size > MAX_PAGE_BYTES:
            break
        data.append(json.loads(payload))
    return data, len(data) < len(payloads)
