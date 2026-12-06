import hashlib
from datetime import date, datetime, time, timedelta
from pathlib import Path

from magister_mcp.core import (
    CATEGORIES,
    TIMEZONE,
    Record,
    Snapshot,
    Store,
    _instant,
    _retention_start,
)

PROFILES = {"demo-a": "Demo learner A", "demo-b": "Demo learner B"}


class DemoProvider:
    """Invented local-only data. Each call computes one explicitly requested section."""

    def snapshot(self, source_id: str, category: str, start: date, end: date) -> Snapshot:
        if source_id not in PROFILES or category not in CATEGORIES:
            return Snapshot("unsupported")
        return Snapshot(
            "ok",
            [
                _demo_record(source_id, category, day)
                for offset in range((end - start).days)
                if (day := start + timedelta(days=offset)).weekday() < 5
            ],
        )


def _demo_record(source_id: str, category: str, day: date) -> Record:
    subject = "Mathematics" if source_id == "demo-a" else "History"
    begins = datetime.combine(day, time(9), TIMEZONE)
    due = _instant(datetime.combine(day, time(16), TIMEZONE))
    year = day.year if day.month >= 8 else day.year - 1
    period = f"{year}-{year + 1}"
    record: Record = {
        "id": _demo_record_id(source_id, category, day),
        "date": day.isoformat(),
        "subject": subject,
    }
    details: dict[str, Record] = {
        "schedule": {
            "starts_at": _instant(begins),
            "ends_at": _instant(begins + timedelta(minutes=45)),
            "title": f"{subject} lesson",
            "status": ("scheduled", "moved", "cancelled")[day.day % 3],
        },
        "homework": {
            "title": "Complete the practice questions",
            "due_at": due,
            "completed": (None, False, True)[day.day % 3],
        },
        "tests": {
            "title": "Practice quiz",
            "due_at": due,
            "kind": "quiz",
            "description": "Review the main topics from this week's practice.",
        },
        "assignments": {
            "title": "Short written exercise",
            "due_at": due,
            "status": ("open", "submitted", "graded")[day.day % 3],
        },
        "grades": {
            "period": period,
            "grade": 6.5 + day.day % 3,
            "scale_max": None if day.day % 6 == 0 else 10.0,
            "weight": None if day.day % 5 == 0 else 1.0,
        },
        "study_guides": {
            "period": period,
            "title": "Practice guide",
            "description": "Review the worked examples and attempt the practice questions.",
        },
        "attendance": {"status": ("present", "late", "absent")[day.day % 3]},
    }
    return record | details[category]


def _demo_record_id(source_id: str, category: str, day: date) -> str:
    # IDs represent a fixed invented event, so repeat acquisition is idempotent.
    return hashlib.sha256(f"{source_id}/{category}/{day}".encode()).hexdigest()[:32]


class FixtureStore(Store):
    def __init__(self, path: Path, *, provider=None, **options):
        super().__init__(path, categories=CATEGORIES, **options)
        self.provider = provider if provider is not None else DemoProvider()
        with self._transaction() as db:
            empty = not db.execute("SELECT 1 FROM students LIMIT 1").fetchone()
        if empty:
            self.update_directory(PROFILES, datetime.max.replace(tzinfo=TIMEZONE))

    def sync_demo(self) -> bool:
        now = self.clock()
        with self._transaction(write=True) as db:
            config = self._config(db)
            last_run = config["last_run_at"]
            if last_run and now - datetime.fromisoformat(last_run) < timedelta(seconds=30):
                return False
            today = now.astimezone(TIMEZONE).date()
            retention_start = _retention_start(today, config["retention_days"])
            scope = db.execute("""
                SELECT s.source_id, p.student_id, p.category
                FROM scope AS p JOIN students AS s ON s.id = p.student_id WHERE p.collect = 1
            """).fetchall()
            if not scope:
                self._clean(db, now, config["retention_days"])
                return False
            for selection in scope:
                category = selection["category"]
                lookback = 7 if category not in ("grades", "study_guides") else 365
                start = max(retention_start, today - timedelta(days=lookback))
                end = today + timedelta(days=1 if category in ("attendance", "grades") else 31)
                snapshot = self.provider.snapshot(selection["source_id"], category, start, end)
                self._promote(db, selection["student_id"], category, start, end, now, snapshot)
            db.execute("UPDATE config SET last_run_at = ?", (_instant(now),))
            self._clean(db, now, config["retention_days"])
        return True
