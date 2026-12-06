import base64
import json
import sqlite3
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

from magister_mcp.core import SCHEMA, Snapshot
from magister_mcp.core import Store as RuntimeStore
from tests.demo_fixture import DemoProvider
from tests.demo_fixture import FixtureStore as Store


class Clock:
    def __init__(self) -> None:
        self.value = datetime(2026, 12, 4, 11, tzinfo=UTC)

    def __call__(self) -> datetime:
        return self.value

    def advance(self, **elapsed: float) -> None:
        self.value += timedelta(**elapsed)


class Scenario(DemoProvider):
    def __init__(self) -> None:
        self.mode = "baseline"
        self.calls: list[tuple[str, str]] = []

    def snapshot(self, source_id: str, category: str, start: date, end: date) -> Snapshot:
        self.calls.append((source_id, category))
        baseline = super().snapshot(source_id, category, start, end)
        if self.mode == "partial":
            return Snapshot("partial", baseline.records[:1])
        if self.mode == "unauthorized":
            return Snapshot("permission_denied")
        if self.mode == "malformed":
            return Snapshot("ok", [baseline.records[0], baseline.records[0]])
        if self.mode == "bad_fields":
            field = {"schedule": "starts_at", "grades": "grade", "homework": "completed"}[category]
            return Snapshot("ok", [baseline.records[0] | {field: "invalid"}, *baseline.records[1:]])
        if self.mode == "changed":
            updated = baseline.records[1] | {"title": "Changed lesson"}
            created = baseline.records[1] | {"id": "new-demo-lesson"}
            return Snapshot("ok", [updated, created, *baseline.records[2:]])
        return baseline


def test_legacy_demo_upgrade_removes_seeded_records_and_disclosure(tmp_path: Path) -> None:
    path = tmp_path / "legacy.sqlite3"
    original_schema = SCHEMA.replace(
        ",\n    source_state TEXT NOT NULL DEFAULT 'unconfigured',"
        "\n    session_valid_until TEXT,\n    connection_account TEXT",
        "",
    ).replace(
        "    policy_revision INTEGER NOT NULL,",
        "    external_enabled INTEGER NOT NULL,\n    policy_revision INTEGER NOT NULL,",
    )
    with sqlite3.connect(path) as old:
        old.executescript(original_schema)
        old.execute("INSERT INTO config VALUES (1, 1, 2, 60, ?, NULL)", (b"\x00" * 32,))
        old.execute(
            "INSERT INTO students VALUES ('fixture-student', 'fixture-source', 'Demo learner')"
        )
        old.execute("INSERT INTO scope VALUES ('fixture-student', 'schedule', 1, 1)")
        old.execute("PRAGMA user_version = 1")
    store = RuntimeStore(path)
    state = store.admin_state()
    assert state["students"] == []
    assert state["retention_days"] == 60
    assert store.list_students()["status"] == "denied"


def test_upgrade_preserves_existing_sharing_choices(tmp_path: Path) -> None:
    path = tmp_path / "cache.sqlite3"
    clock = Clock()
    store = RuntimeStore(path, clock=clock)
    student = "fixture-student"
    collection = {student: {"schedule", "homework", "tests"}}
    disclosure = {student: {"homework"}}
    store.update_directory({student: "Fixture learner"}, clock() + timedelta(hours=1))
    store.set_policy(collection, disclosure, 30)
    with sqlite3.connect(path) as old:
        old.execute("ALTER TABLE config ADD external_enabled INTEGER NOT NULL DEFAULT 0")
        old.execute("PRAGMA user_version = 4")
    upgraded = RuntimeStore(path, clock=clock)
    state = upgraded.admin_state()
    assert state["students"][0]["disclose"] == ["homework"]
    assert upgraded.list_students()["status"] == "ok"
    assert upgraded.query(student, "schedule")["status"] == "denied"


def test_upgrade_adopts_collection_for_an_untouched_first_login_scope(tmp_path: Path) -> None:
    path = tmp_path / "cache.sqlite3"
    clock = Clock()
    student = "fixture-student"
    store = RuntimeStore(path, clock=clock)
    store.update_directory(
        {student: "Fixture learner"}, clock() + timedelta(hours=1), account_key="fixture-account"
    )
    with sqlite3.connect(path) as old:
        old.execute("UPDATE scope SET disclose = 0")
        old.execute("ALTER TABLE config ADD external_enabled INTEGER NOT NULL DEFAULT 0")
        old.execute("PRAGMA user_version = 4")
    upgraded = RuntimeStore(path, clock=clock)
    assert upgraded.list_students()["data"] == [{"student_id": student, "label": "Fixture learner"}]
    assert set(upgraded.admin_state()["students"][0]["disclose"]) == {
        "schedule",
        "homework",
        "tests",
    }


def students(store: Store) -> tuple[str, str]:
    profiles = store.admin_state()["students"]
    return profiles[0]["student_id"], profiles[1]["student_id"]


def test_distinct_policy_boundaries_and_stable_ids(tmp_path: Path) -> None:
    db = tmp_path / "store.db"
    provider = Scenario()
    clock = Clock()
    store = Store(db, clock=clock, provider=provider)
    first, second = students(store)
    assert store.list_students()["data"] == []
    assert not store.sync_demo()
    assert provider.calls == []

    store.set_policy({first: {"schedule"}}, {first: {"schedule"}, second: {"schedule"}}, 30)
    assert store.query(first, "schedule")["status"] == "cache_miss"
    assert store.sync_demo()
    assert not store.sync_demo()
    assert provider.calls == [("demo-a", "schedule")]
    assert store.list_students()["data"] == [{"student_id": first, "label": "Demo learner A"}]
    assert store.query(second, "schedule") == store.query("missing", "schedule")
    assert store.connection_status(second)["data"] is None
    assert store.query(first, "homework")["status"] == "denied"

    reopened = Store(db, clock=clock)
    assert students(reopened) == (first, second)
    assert reopened.query(first, "schedule")["status"] == "ok"
    assert db.stat().st_mode & 0o777 == 0o600
    reopened.purge(category="schedule")
    assert reopened.list_students()["data"] == []
    with sqlite3.connect(db) as connection:
        assert connection.execute("SELECT COUNT(*) FROM records").fetchone()[0] == 0


def test_generations_partial_recovery_and_change_cursor(tmp_path: Path) -> None:
    clock = Clock()
    provider = Scenario()
    store = Store(tmp_path / "store.db", clock=clock, provider=provider)
    first, second = students(store)
    scope = {first: {"schedule"}, second: {"schedule"}}
    store.set_policy(scope, scope, 30)
    assert store.sync_demo()
    assert store.changes(first)["data"] == []

    baseline = store.query(first, "schedule", limit=1)
    cursor = baseline["meta"]["next_cursor"]
    assert isinstance(cursor, str)
    assert store.query(first, "schedule", limit=1, cursor=cursor)["status"] == "ok"
    assert store.query(second, "schedule", limit=1, cursor=cursor)["status"] == "reset_required"
    assert (
        store.query(first, "schedule", limit=1, cursor=cursor + "0")["status"] == "reset_required"
    )
    revision = store.admin_state()["policy_revision"]
    store.set_policy(scope, scope, 30, revision)
    assert store.admin_state()["policy_revision"] == revision

    for outcome in ("partial", "malformed", "bad_fields"):
        provider.mode = outcome
        clock.advance(minutes=1)
        assert store.sync_demo()
        result = store.query(first, "schedule", limit=1)
        assert result["data"] == baseline["data"]
        assert result["meta"]["coverage"]["complete"] is False
        assert store.changes(first)["data"] == []

    provider.mode = "changed"
    clock.advance(minutes=1)
    assert store.sync_demo()
    assert store.query(first, "schedule", limit=1, cursor=cursor)["status"] == "reset_required"
    changes = store.changes(first)
    assert changes["data"] is not None
    assert {event["kind"] for event in changes["data"]} == {"created", "updated", "removed"}
    first_page = store.changes(first, limit=1)
    cursor = first_page["meta"]["next_cursor"]
    assert isinstance(cursor, str) and first_page["data"]
    _, position, _, ceiling = json.loads(base64.urlsafe_b64decode(cursor.split(".", 1)[0]))
    assert position[:2] == [first_page["data"][0]["observed_at"], first_page["data"][0]["id"]]
    assert ceiling == clock.value.isoformat()
    clock.advance(seconds=1)
    second_page = store.changes(first, limit=1, cursor=cursor)
    assert second_page["data"] != first_page["data"]
    assert store.changes(second, limit=1, cursor=cursor)["status"] == "reset_required"

    clock.advance(minutes=1)
    assert store.sync_demo()
    assert store.changes(first)["data"] == changes["data"]
    store.set_policy(scope, {}, 30)
    assert store.changes(first, limit=1, cursor=cursor)["status"] == "denied"


def test_retention_coverage_grade_and_auth_boundaries(tmp_path: Path) -> None:
    clock = Clock()
    provider = Scenario()
    db = tmp_path / "store.db"
    store = Store(db, clock=clock, provider=provider)
    first, _ = students(store)
    scope = {first: {"schedule", "grades", "homework"}}
    store.set_policy(scope, scope, 30)
    assert store.sync_demo()

    today = clock.value.date()
    assert (
        store.query(first, "schedule", start=today, end=today + timedelta(days=32))["status"]
        == "invalid_input"
    )
    gap = store.query(first, "schedule", start=today - timedelta(days=8), end=today)
    assert gap["status"] == "partial"
    assert gap["meta"]["coverage"]["complete"] is False
    empty = store.query(
        first, "schedule", start=today + timedelta(days=1), end=today + timedelta(days=2)
    )
    assert empty["status"] == "ok"
    assert empty["data"] == []
    homework = store.query(first, "homework", completion="completed")
    assert homework["data"]
    assert all(record["completed"] is True for record in homework["data"])
    grade = store.grade_summary(first)
    assert grade["data"]
    assert grade["data"][0]["provenance"] == "local_weighted"
    assert int(grade["data"][0]["included"] or 0) > 0
    assert grade["data"][0]["missing_scale"]
    assert grade["data"][0]["missing_weight"]
    provider.mode = "bad_fields"
    clock.advance(minutes=1)
    assert store.sync_demo()
    assert store.grade_summary(first)["data"] == grade["data"]
    assert store.grade_summary(first)["meta"]["warnings"] == [
        "Latest synchronization outcome: malformed."
    ]

    store.set_policy(scope, scope, 1)
    assert store.changes(first, since=clock.value - timedelta(days=7))["status"] == "reset_required"
    with sqlite3.connect(db) as connection:
        assert (
            connection.execute("SELECT min(date) FROM records").fetchone()[0] == today.isoformat()
        )

    provider.mode = "unauthorized"
    clock.advance(minutes=1)
    assert store.sync_demo()
    denied = store.query(first, "schedule")
    assert denied["status"] == "permission_denied"
    assert denied["data"] is None

    provider.mode = "baseline"
    clock.advance(minutes=1)
    assert store.sync_demo()
    clock.advance(days=2)
    assert store.query(first, "schedule")["status"] == "stale"
    assert store.query(first, "schedule")["data"] is None


def test_amsterdam_midnight_and_dst(tmp_path: Path) -> None:
    clock = Clock()
    clock.value = datetime(2026, 3, 29, 22, 30, tzinfo=UTC)
    store = Store(tmp_path / "store.db", clock=clock)
    first, _ = students(store)
    scope = {first: {"schedule"}}
    store.set_policy(scope, scope, 30)
    store.sync_demo()
    result = store.query(first, "schedule", limit=1)
    assert result["data"]
    assert result["data"][0]["date"] == "2026-03-30"
    assert str(result["data"][0]["starts_at"]).startswith("2026-03-30T07:00:00")
