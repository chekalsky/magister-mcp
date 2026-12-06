from __future__ import annotations

import io
import json
import re
import subprocess
import sys
from datetime import UTC, date, datetime, timedelta
from email.message import Message
from pathlib import Path
from urllib.request import HTTPSHandler, build_opener
from urllib.response import addinfourl

import pytest
from starlette.testclient import TestClient

from magister_mcp.admin import create_admin_app
from magister_mcp.core import Store
from magister_mcp.magister_auto import Attempt, Credentials, refresh_magister
from magister_mcp.magister_probe import check
from magister_mcp.magister_session import MagisterSession, load_session, save_session
from magister_mcp.magister_source import (
    CALENDAR_SCOPE,
    MagisterProblem,
    MagisterSource,
    _NoRedirect,
)
from magister_mcp.mcp_app import create_mcp_app

NOW = datetime(2026, 12, 4, 9, tzinfo=UTC)
SESSION = MagisterSession("demo-school", "invented-session-material", NOW + timedelta(hours=1))
IDENTITY_KEY = b"fixture-and-not-an-installation-key"
START = date(2026, 12, 4)
END = date(2026, 12, 5)
ROOT = "https://demo-school.magister.net/api/"
QUERY = "?van=2026-12-04&tot=2026-12-04"
A = {"Id": 201, "Roepnaam": "Demo", "Achternaam": "Learner"}
B = {"Id": 202, "Roepnaam": "Demo", "Achternaam": "Learner"}
CALENDAR = "personen/201/afspraken" + QUERY
CHANGES = "personen/201/roosterwijzigingen" + QUERY


class ScriptedHTTPS(HTTPSHandler):
    def __init__(self) -> None:
        super().__init__()
        self.pending = []
        self.visited = []

    def queue(self, path, body, *, status=200, headers=None) -> None:
        self.pending.append((ROOT + path, status, body, headers or {}))

    def https_open(self, request):
        self.visited.append((request.get_method(), request.full_url))
        assert request.get_method() == "GET"
        assert request.get_header("Authorization") == f"Bearer {SESSION.access_token}"
        assert self.pending, "Unexpected Magister request"
        url, status, body, headers = self.pending.pop(0)
        assert request.full_url == url
        message = Message()
        message["Content-Type"] = "application/json"
        for key, value in headers.items():
            message[key] = value
        raw = body if isinstance(body, bytes) else json.dumps(body).encode()
        response = addinfourl(io.BytesIO(raw), message, url, status)
        response.msg = "synthetic response"
        return response

    def discovery(self, children=(A, B)) -> None:
        self.queue("account", {"Persoon": {"Id": "101"}})
        self.queue("personen/101/kinderen", {"Items": list(children)})


def provider(handler: ScriptedHTTPS) -> MagisterSource:
    return MagisterSource(
        SESSION, IDENTITY_KEY, opener=build_opener(handler, _NoRedirect()), clock=lambda: NOW
    )


def appointment(identifier, info_type=0, **changes):
    return {
        "Id": identifier,
        "Type": 13,
        "Status": 1,
        "InfoType": info_type,
        "Start": "2026-12-03T23:15:00Z",
        "Eind": "2026-12-04T00:00:00Z",
        "Omschrijving": "Lesson",
        "Vak": {"Naam": "Synthetic maths"},
        "Docent": {"Naam": "SENTINEL-TEACHER"},
        "Lokatie": "SENTINEL-ROOM",
        **changes,
    }


def known_child(source: MagisterSource, handler: ScriptedHTTPS):
    handler.discovery((A,))
    return source.discover_children()[0].student_id


def test_parent_directory_and_scoped_calendar() -> None:
    fake = ScriptedHTTPS()
    source = provider(fake)
    fake.discovery()
    profiles = source.discover_children()
    assert len({child.student_id for child in profiles}) == 2
    assert {child.label for child in profiles} == {"Demo Learner"}
    fake.discovery(reversed((A, B)))
    assert provider(fake).discover_children() == profiles
    # Look up only the first authorized fixture identity; never use the shared name.
    student = known_child(source, fake)
    other = next(child.student_id for child in profiles if child.student_id != student)

    for unknown in (other, "201", "../../other"):
        assert (
            source.snapshot(
                unknown, CALENDAR_SCOPE, START, END, collection={student: CALENDAR_SCOPE}
            )["schedule"].status
            == "denied"
        )
    assert (
        source.snapshot(student, {"homework"}, START, END, collection={student: {"homework"}})[
            "homework"
        ].status
        == "denied"
    )
    assert (
        source.snapshot(student, {"messages"}, START, END, collection={student: {"messages"}})[
            "messages"
        ].status
        == "unsupported"
    )
    assert (
        source.snapshot(student, {"schedule"}, START, START, collection={student: CALENDAR_SCOPE})[
            "schedule"
        ].status
        == "invalid_input"
    )
    assert not fake.pending

    fake.queue(
        CALENDAR,
        {
            "Items": [
                appointment(301),
                appointment(
                    302,
                    1,
                    Afgerond=False,
                    Inhoud='<p>Read <a href="https://unused.invalid">page 2</a></p>',
                ),
                appointment(303, 1, Inhoud="Unknown completion"),
                appointment(304, 2, Inhoud="<script>HIDDEN-SCRIPT</script><p>Chapter 1</p>"),
            ]
        },
    )
    fake.queue(CHANGES, {"Items": [appointment(301, Status=5)]})
    results = source.snapshot(
        student, CALENDAR_SCOPE, START, END, collection={student: CALENDAR_SCOPE}
    )
    assert {result.status for result in results.values()} == {"ok"}
    schedule = results["schedule"].records
    assert sum(record["status"] == "cancelled" for record in schedule) == 1
    assert {record["date"] for record in schedule} == {"2026-12-04"}
    assert {record["completed"] for record in results["homework"].records} == {False, None}
    assert results["homework"].records[0]["title"] == "Read page 2"
    assert results["tests"].records[0]["description"] == "Chapter 1"
    assert all(
        text not in repr(results) for text in ("SENTINEL", "unused.invalid", "HIDDEN-SCRIPT")
    )
    assert not fake.pending

    fake.queue(CALENDAR, {"Items": []})
    result = source.snapshot(
        student, {"homework"}, START, END, collection={student: CALENDAR_SCOPE}
    )
    assert result["homework"].status == "ok" and not result["homework"].records
    assert not fake.pending


@pytest.mark.parametrize(
    ("response", "http_status", "headers", "expected", "delay"),
    [
        ({"Items": [], "TotalCount": 2}, 200, {}, "partial", None),
        ({"Items": [None]}, 200, {}, "malformed", None),
        ({"Items": [appointment(301), appointment(301)]}, 200, {}, "malformed", None),
        ({"Items": [appointment(301, Start="2026-12-04T09:00:00")]}, 200, {}, "malformed", None),
        ({"Items": [appointment(301, Start="2026-12-06T09:00:00Z")]}, 200, {}, "partial", None),
        ({"Items": []}, 200, {"Content-Length": "1048577"}, "malformed", None),
        (b"x" * 1_048_577, 200, {}, "malformed", None),
        ({"Items": []}, 400, {}, "malformed", None),
        ("SecurityToken expired", 400, {}, "auth_required", None),
        ({"message": "SENTINEL"}, 401, {}, "auth_required", None),
        ({"message": "SENTINEL"}, 403, {}, "permission_denied", None),
        ({"Fouttype": "OnvoldoendePrivileges"}, 200, {}, "permission_denied", None),
        ({}, 404, {}, "unsupported", None),
        ({}, 429, {"Retry-After": "600"}, "rate_limited", 600),
        ({}, 503, {}, "unavailable", None),
    ],
)
def test_source_outcomes_and_no_retries(response, http_status, headers, expected, delay) -> None:
    fake = ScriptedHTTPS()
    source = provider(fake)
    student = known_child(source, fake)
    # A homework appointment exercises record normalization without a second endpoint.
    if isinstance(response, dict) and any(
        isinstance(item, dict) for item in response.get("Items", [])
    ):
        response = response | {"Items": [item | {"InfoType": 1} for item in response["Items"]]}
    fake.queue(CALENDAR, response, status=http_status, headers=headers)
    result = source.snapshot(
        student, {"homework"}, START, END, collection={student: CALENDAR_SCOPE}
    )["homework"]
    assert result.status == expected
    assert result.retry_after_seconds == delay
    assert not result.records and not fake.pending
    if expected == "auth_required":
        with pytest.raises(MagisterProblem, match="^auth_required$"):
            source.discover_children()
        assert len(fake.visited) == 3


def test_redirect_and_parent_restrictions() -> None:
    fake = ScriptedHTTPS()
    source = provider(fake)
    fake.queue("account", b"", status=302, headers={"Location": "https://other.invalid/sentinel"})
    with pytest.raises(MagisterProblem, match="^unavailable$"):
        source.discover_children()
    assert len(fake.visited) == 1
    fake.queue("account", {"Persoon": {"Id": 101}})
    fake.queue("personen/101/kinderen", {"Fouttype": "OnvoldoendePrivileges"})
    with pytest.raises(MagisterProblem, match="^permission_denied$"):
        source.discover_children()
    fake.discovery((A, {"Id": "202/other", "Roepnaam": "Invalid"}))
    with pytest.raises(MagisterProblem, match="^malformed$"):
        source.discover_children()
    assert not fake.pending


def test_rejected_second_request_blocks_whole_session() -> None:
    fake = ScriptedHTTPS()
    source = provider(fake)
    student = known_child(source, fake)
    fake.queue(CALENDAR, {"Items": [appointment(301, 1)]})
    fake.queue(CHANGES, {}, status=401)
    results = source.snapshot(
        student, CALENDAR_SCOPE, START, END, collection={student: CALENDAR_SCOPE}
    )
    assert {result.status for result in results.values()} == {"auth_required"}
    assert all(not result.records for result in results.values())
    assert not fake.pending


def test_timeout_is_sanitized_and_not_retried() -> None:
    class TimeoutHTTPS(HTTPSHandler):
        calls = 0

        def https_open(self, request):
            self.calls += 1
            raise TimeoutError("SENTINEL raw connection details")

    handler = TimeoutHTTPS()
    source = MagisterSource(SESSION, IDENTITY_KEY, opener=build_opener(handler), clock=lambda: NOW)
    with pytest.raises(MagisterProblem, match="^unavailable$"):
        source.discover_children()
    assert handler.calls == 1


@pytest.mark.parametrize("school", ["accounts", "demo.magister.net", "foreign.invalid", "demo:443"])
def test_session_uses_a_school_label(school: str) -> None:
    with pytest.raises(ValueError, match="Invalid Magister school label"):
        MagisterSession(school, SESSION.access_token, SESSION.expires_at)


def test_owner_only_session_roundtrip_and_expiry(tmp_path: Path) -> None:
    path = tmp_path / "session.json"
    assert load_session(path) is None
    save_session(path, SESSION)
    assert path.stat().st_mode & 0o777 == 0o600
    assert load_session(path) == SESSION
    assert SESSION.access_token not in repr(SESSION)

    expired = MagisterSession(SESSION.school, SESSION.access_token, NOW)
    save_session(path, expired)
    assert load_session(path) == expired
    fake = ScriptedHTTPS()
    source = MagisterSource(expired, IDENTITY_KEY, opener=build_opener(fake), clock=lambda: NOW)
    with pytest.raises(MagisterProblem, match="^auth_required$"):
        source.discover_children()
    assert not fake.visited

    path.chmod(0o644)
    with pytest.raises(ValueError, match="owner-only file"):
        load_session(path)
    link = tmp_path / "link"
    link.symlink_to(path)
    with pytest.raises(ValueError, match="safely"):
        load_session(link)


def test_account_probe_starts_offline_and_never_walks_the_household(tmp_path: Path) -> None:
    path = tmp_path / "session.json"
    save_session(path, SESSION)
    handler = ScriptedHTTPS()
    opener = build_opener(handler, _NoRedirect())
    assert check(path, opener=opener, clock=lambda: NOW) == (
        0,
        "Session file preflight passed. No request made.",
    )
    assert not handler.visited

    handler.queue("account", {"Persoon": {"Id": 101, "Roepnaam": "SENTINEL private name"}})
    assert check(path, connect=True, opener=opener, clock=lambda: NOW) == (
        0,
        "Magister account check passed.",
    )
    assert handler.visited == [("GET", ROOT + "account")]

    handler.queue("account", {"message": "SENTINEL rejected session"}, status=401)
    assert check(path, connect=True, opener=opener, clock=lambda: NOW) == (
        1,
        "Magister account check failed (auth_required).",
    )
    assert len(handler.visited) == 2 and not handler.pending


def test_account_probe_cli_rejects_missing_session(tmp_path: Path) -> None:
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "magister_mcp.magister_probe",
            "--session-file",
            str(tmp_path / "session.json"),
            "--connect",
        ],
        capture_output=True,
        text=True,
        timeout=5,
    )
    assert result.returncode == 2
    assert result.stdout == "Session file missing.\n"
    assert not result.stderr


def test_login_downloads_the_calendar_and_preserves_a_narrowed_scope(tmp_path: Path) -> None:
    store = Store(tmp_path / "cache.sqlite3", clock=lambda: NOW)
    session_file = tmp_path / "session.json"
    fake = ScriptedHTTPS()
    opener = build_opener(fake, _NoRedirect())
    credentials = Credentials(SESSION.school, "fixture-parent", "fixture-password", "")
    logins = []

    def login(*args):
        logins.append(1)
        return SESSION

    def source(session, identity_key):
        return MagisterSource(session, identity_key, opener=opener, clock=lambda: NOW)

    def refresh():
        return refresh_magister(
            store, session_file, credentials, source_factory=source, login=login
        )

    assert store.admin_state()["students"] == []
    window = "?van=2026-11-27&tot=2026-12-27"
    fake.discovery((A,))
    fake.queue("personen/201/afspraken" + window, {"Items": [appointment(301, 1, Afgerond=False)]})
    fake.queue("personen/201/roosterwijzigingen" + window, {"Items": []})
    assert refresh() == Attempt("ready", 900)
    assert len(fake.visited) == 4
    chosen = store.admin_state()["students"][0]["student_id"]
    assert store.admin_state()["preview"]
    assert store.list_students()["data"] == [{"student_id": chosen, "label": "Demo Learner"}]
    bearer = "invented-mcp-bearer-for-contract-test"
    with TestClient(create_mcp_app(store, bearer, allowed_hosts=("testserver",))) as client:
        response = client.post(
            "/mcp",
            headers={
                "Authorization": f"Bearer {bearer}",
                "Accept": "application/json, text/event-stream",
            },
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "get_homework", "arguments": {"student_id": chosen}},
            },
        )
    assert response.status_code == 200
    result = response.json()["result"]["structuredContent"]
    assert result["status"] == "ok" and result["data"][0]["completed"] is False
    assert logins == [1]

    # A later linked profile requires approval and its calendar is never fetched here.
    children = (A, B | {"Roepnaam": "Other"})
    calendar = set(CALENDAR_SCOPE)
    with pytest.raises(ValueError, match="calendar categories together"):
        store.set_policy({chosen: {"homework"}}, {chosen: {"homework"}}, 30)
    store.set_policy({chosen: calendar}, {chosen: {"homework"}}, 30)
    fake.discovery(reversed(children))
    fake.queue("personen/201/afspraken" + window, {"Items": [appointment(301, 1, Afgerond=False)]})
    fake.queue("personen/201/roosterwijzigingen" + window, {"Items": []})
    assert refresh().status == "ready"
    assert logins == [1]
    other = next(
        row["student_id"] for row in store.admin_state()["students"] if row["student_id"] != chosen
    )
    assert store.query(chosen, "homework")["data"][0]["completed"] is False
    assert store.query(other, "homework")["status"] == "denied"
    assert store.query(chosen, "schedule")["status"] == "denied"
    assert {item["category"] for item in store.admin_state()["preview"]} == {"schedule", "homework"}
    assert Store(store.path, clock=lambda: NOW).list_students()["status"] == "ok"
    assert not fake.pending

    fake.discovery(children)
    fake.queue("personen/201/afspraken" + window, {}, status=401)
    assert refresh() == Attempt("auth_required")
    assert store.admin_state()["preview"] == []
    assert store.list_students()["status"] == "denied"
    assert store.query(chosen, "homework")["status"] == "denied"
    assert not fake.pending


def test_optional_magister_categories_reach_mcp_with_independent_scope(tmp_path: Path) -> None:
    store = Store(tmp_path / "cache.sqlite3", clock=lambda: NOW)
    session_file = tmp_path / "session.json"
    credentials = Credentials(SESSION.school, "fixture-parent", "fixture-password", "")
    fake = ScriptedHTTPS()
    opener = build_opener(fake, _NoRedirect())

    def refresh():
        return refresh_magister(
            store,
            session_file,
            credentials,
            source_factory=lambda session, key: MagisterSource(
                session, key, opener=opener, clock=lambda: NOW
            ),
            login=lambda *args: SESSION,
        )

    fake.discovery((A,))
    window = "?van=2026-11-27&tot=2026-12-27"
    fake.queue("personen/201/afspraken" + window, {"Items": []})
    fake.queue("personen/201/roosterwijzigingen" + window, {"Items": []})
    assert refresh() == Attempt("ready", 900)
    profile = store.admin_state()["students"][0]
    student = profile["student_id"]
    assert set(profile["collect"]) == set(profile["disclose"]) == CALENDAR_SCOPE
    assert store.query(student, "grades")["status"] == "denied"
    extras = {"assignments", "grades", "study_guides", "attendance"}
    origin = "http://127.0.0.1:8787"
    with TestClient(
        create_admin_app(store, "fixture-admin"),
        base_url=origin,
        client=("127.0.0.1", 50000),
    ) as admin:
        page = admin.post(
            "/login", headers={"Origin": origin}, data={"password": "fixture-admin"}
        ).text
        fields = {
            f"{operation}.{student}.{category}": "1"
            for operation in ("collect", "disclose")
            for category in extras
        }
        assert all(f'name="{name}"' in page for name in fields)
        csrf = re.findall(r'name="csrf" value="([^"]+)"', page)[0]
        revision = store.admin_state()["policy_revision"]
        assert (
            admin.post(
                "/policy",
                headers={"Origin": origin},
                data={**fields, "csrf": csrf, "revision": str(revision), "retention": "30"},
            ).status_code
            == 200
        )
    assert store.collection_plan()[3] == {student: extras}

    def queue_extras(grades):
        fake.discovery((A,))
        fake.queue(
            "personen/201/opdrachten",
            {
                "Items": [
                    {
                        "Id": 501,
                        "Titel": "Example essay",
                        "Vak": "History",
                        "InleverenVoor": "2026-12-06T15:00:00Z",
                        "IngeleverdOp": "2026-12-03T15:00:00Z",
                        "Bijlagen": ["PRIVATE-ATTACHMENT"],
                    }
                ]
            },
        )
        fake.queue(
            "personen/201/absenties?van=2026-11-27&tot=2026-12-04",
            {
                "Items": [
                    {
                        "Id": 601,
                        "Start": "2026-12-03T08:00:00Z",
                        "Code": "TL",
                        "Omschrijving": "PRIVATE-ATTENDANCE-REASON",
                        "Afspraak": {"Vakken": [{"Naam": "History"}]},
                    }
                ]
            },
        )
        fake.queue(
            "personen/201/aanmeldingen",
            {
                "Items": [
                    {"Id": 701, "Start": "2026-08-01", "Einde": "2027-07-31", "Lesperiode": "2627"}
                ]
            },
        )
        fake.queue("aanmeldingen/701/cijfers", grades)
        fake.queue("leerlingen/201/studiewijzers", {"Items": [{"Id": 801}]})
        fake.queue(
            "leerlingen/201/studiewijzers/801",
            {
                "Titel": "Term guide",
                "Vak": {"Naam": "History"},
                "Van": "2026-09-01",
                "TotEnMet": "2027-01-20",
                "Onderdelen": {
                    "Items": [
                        {
                            "Titel": "Chapter 1",
                            "Omschrijving": "<p>Read pages 1–3</p><script>PRIVATE-SCRIPT</script>",
                            "Bijlagen": ["PRIVATE-ATTACHMENT"],
                        }
                    ]
                },
            },
        )

    column = {"naam": "ge101", "weegfactor": 2, "periode": {"code": "per1"}}
    grades = [
        {"id": 900, "ingevoerdOp": "2026-10-15T10:00:00Z", "waarde": "8,0", "kolom": column},
        {"id": 901, "ingevoerdOp": "2026-11-15T10:00:00Z", "waarde": "7,5", "kolom": column},
        {
            "id": 902,
            "ingevoerdOp": "2026-12-03T10:00:00Z",
            "waarde": "V",
            "cijferGetal": 0,
            "kolom": column,
            "teltMee": False,
        },
    ]
    queue_extras({"items": grades})
    assert refresh() == Attempt("ready", 900)
    assert not fake.pending
    assert store.query(student, "schedule")["status"] == "denied"
    assert (
        next(
            row["record_count"]
            for row in store.admin_state()["sections"]
            if row["category"] == "grades"
        )
        == 2
    )

    bearer = "invented-mcp-bearer-for-contract-test"
    with TestClient(create_mcp_app(store, bearer, allowed_hosts=("testserver",))) as client:

        def call(name):
            response = client.post(
                "/mcp",
                headers={
                    "Authorization": f"Bearer {bearer}",
                    "Accept": "application/json, text/event-stream",
                },
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": name, "arguments": {"student_id": student}},
                },
            )
            result = response.json()["result"]["structuredContent"]
            assert "PRIVATE-" not in json.dumps(result)
            return result

        assert call("get_assignments")["data"][0]["status"] == "submitted"
        assert call("get_attendance")["data"][0]["status"] == "late"
        assert call("get_study_guides")["data"][0]["description"] == "Chapter 1 Read pages 1–3"
        numeric, qualitative = call("get_grades")["data"]
        assert (numeric["grade"], numeric["weight"], numeric["scale_max"]) == (7.5, 2, None)
        assert (qualitative["grade"], qualitative["mark"], qualitative["weight"]) == (None, "V", 2)
        assert qualitative["counts_toward_average"] is False
        summary = call("get_grade_summary")["data"][0]
        assert (summary["grade"], summary["non_numeric"], summary["missing_scale"]) == (None, 1, 2)

        queue_extras({"items": [], "totalCount": len(grades)})
        assert refresh() == Attempt("ready", 900)
        assert not fake.pending
        retained = call("get_grades")
        assert retained["status"] == "partial" and retained["data"] == [numeric, qualitative]

        store.set_policy({student: extras}, {student: extras - {"grades"}}, 30)
        assert call("get_grades")["status"] == "denied"


def test_revoking_collection_during_the_first_request_prevents_followup_and_promotion(
    tmp_path: Path,
) -> None:
    store = Store(tmp_path / "cache.sqlite3", clock=lambda: NOW)
    session_file = tmp_path / "session.json"
    credentials = Credentials(SESSION.school, "fixture-parent", "fixture-password", "")

    class RevokeAfterCalendar(ScriptedHTTPS):
        def https_open(self, request):
            response = super().https_open(request)
            if "/afspraken?" in request.full_url:
                store.set_policy({}, {}, 30)
            return response

    fake = RevokeAfterCalendar()
    opener = build_opener(fake, _NoRedirect())

    def refresh(*, initial=False):
        fake.discovery((A,))
        if initial:
            fake.queue(
                "personen/201/afspraken?van=2026-11-27&tot=2026-12-27",
                {"Items": [appointment(301, 1)]},
            )
        return refresh_magister(
            store,
            session_file,
            credentials,
            source_factory=lambda session, key: MagisterSource(
                session, key, opener=opener, clock=lambda: NOW
            ),
            login=lambda *args: SESSION,
        )

    assert refresh(initial=True).status == "ready"
    assert refresh().status == "ready"
    assert not fake.pending
    assert store.admin_state()["sections"] == []
