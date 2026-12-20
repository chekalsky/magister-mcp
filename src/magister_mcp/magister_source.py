"""Bounded read-only Magister requests over a provisioned parent session."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
from collections.abc import Callable, Mapping, Set
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from email.utils import parsedate_to_datetime
from html.parser import HTMLParser
from http.client import HTTPException
from time import monotonic
from types import SimpleNamespace
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import SplitResult, urlencode, urljoin, urlsplit
from urllib.request import (
    HTTPCookieProcessor,
    HTTPErrorProcessor,
    HTTPRedirectHandler,
    HTTPSHandler,
    OpenerDirector,
    ProxyHandler,
    Request,
    build_opener,
)

from ._vendor.magister import (
    AFSPRAAK_INFO_TYPE,
    AFSPRAAK_TYPE,
    SESSION_EXPIRED_RESPONSES,
    AuthCodeError,
    Magister,
    _RateLimitReached,
)
from .core import CALENDAR_CATEGORIES, CATEGORIES, TIMEZONE, Record, SectionStatus, Snapshot
from .magister_session import MagisterSession, school_host

CALENDAR_SCOPE = frozenset(CALENDAR_CATEGORIES)
_MAX_RESPONSE = 1_048_576
_MAX_ITEMS = 400
_IDENTIFIER = re.compile(r"[1-9][0-9]{0,17}")
_TEST_TYPES = frozenset({2, 3, 4, 5})
_ACCOUNT_HOST = "accounts.magister.net"
_LOGIN_POSTS = frozenset(
    f"/challenges/{step}"
    for step in ("current", "username", "password", "select-user", "soft-token")
)
_REDIRECTS = frozenset({301, 302, 303, 307, 308})


class MagisterProblem(Exception):
    """Sanitized source result. Carries neither HTTP details nor a response body."""

    def __init__(self, status: SectionStatus, retry_after_seconds: int | None = None):
        super().__init__(status)
        self.status = status
        self.retry_after_seconds = retry_after_seconds


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl) -> None:
        fp.close()
        raise MagisterProblem("unavailable")


def _retry_after(value: str) -> int:
    if value.isascii() and value.isdecimal() and len(value) <= 10:
        return max(1, int(value))
    try:
        retry_at = parsedate_to_datetime(value)
        return max(1, int((retry_at - datetime.now(UTC)).total_seconds()) + 1)
    except (TypeError, ValueError, OverflowError):
        return 17


def _bounded_body(response: Any, deadline: float) -> bytes:
    size = response.headers.get("Content-Length", "")
    if size and (not size.isdecimal() or len(size) > 10 or int(size) > _MAX_RESPONSE):
        raise MagisterProblem("malformed")
    read_chunk = getattr(response, "read1", response.read)
    raw = bytearray()
    while monotonic() < deadline:
        chunk = read_chunk(min(65_536, _MAX_RESPONSE + 1 - len(raw)))
        if not chunk:
            return bytes(raw)
        raw.extend(chunk)
        if len(raw) > _MAX_RESPONSE:
            raise MagisterProblem("malformed")
    raise MagisterProblem("unavailable")


class _ExplicitRedirects(HTTPErrorProcessor):
    def http_response(self, request, response):
        return response

    https_response = http_response


def _url(value: str, host: str) -> SplitResult:
    if re.search(r"[\\\x00-\x20\x7f]", value):
        raise MagisterProblem("denied")
    try:
        parts = urlsplit(value)
    except ValueError:
        raise MagisterProblem("denied") from None
    if parts.scheme != "https" or parts.netloc != host:
        raise MagisterProblem("denied")
    return parts


def _expiry(fields: dict[str, list[str]], token: str, now: datetime) -> datetime:
    if "expires_in" in fields:
        supplied = fields["expires_in"]
        if len(supplied) != 1:
            raise MagisterProblem("malformed")
        lifetime = supplied[0]
        if not re.fullmatch(r"[1-9][0-9]{0,5}", lifetime):
            raise MagisterProblem("malformed")
        expires = now + timedelta(seconds=int(lifetime))
    else:
        # The JWT payload is an expiry hint. The school API validates the bearer.
        try:
            payload = token.split(".")[1]
            claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
            expires = datetime.fromtimestamp(claims["exp"], UTC)
        except (ValueError, TypeError, KeyError, IndexError, OSError, OverflowError):
            raise MagisterProblem("malformed") from None
    if expires <= now:
        raise MagisterProblem("auth_required")
    return expires


class _AccountTransport(Magister):
    def __init__(self, host: str, code: Callable[[], str], https_handler: HTTPSHandler | None):
        self._host = host
        self._callback: SplitResult | None = None
        super().__init__(
            SimpleNamespace(
                xsrftoken=None,
                accesstoken=None,
                schoolserver=host,
                magisterserver=_ACCOUNT_HOST,
                one_time_code=code,
                verbose=False,
                json=True,
                debug=False,
                authcode="0" * 32,
            )
        )
        self.opener = build_opener(
            ProxyHandler({}),
            HTTPCookieProcessor(self.cj),
            _ExplicitRedirects(),
            *([https_handler] if https_handler is not None else []),
        )

    def _read_response(self, req: Request, **kwargs: Any) -> tuple[Any, bytes]:
        body = kwargs.get("data")
        school_config = f"https://{self._host}/oidc_config.js"
        host = self._host if body is None and req.full_url == school_config else _ACCOUNT_HOST
        target = _url(req.full_url, host)
        if target.fragment or (
            body is not None and (target.query or target.path not in _LOGIN_POSTS)
        ):
            raise MagisterProblem("denied")
        deadline = monotonic() + 10
        try:
            response = self.opener.open(req, data=body, timeout=5)
            with response:
                status = response.code
                if status in (400, 401, 403):
                    raw = _bounded_body(response, deadline)
                    try:
                        error = json.loads(raw)
                    except (ValueError, RecursionError):
                        error = None
                    if isinstance(error, dict) and error.get("error") == "AuthCodeValidation":
                        raise AuthCodeError
                    raise MagisterProblem("auth_required")
                if status == 429:
                    raise MagisterProblem(
                        "rate_limited", _retry_after(response.headers.get("Retry-After", ""))
                    )
                if status != 200 and (status not in _REDIRECTS or body is not None):
                    raise MagisterProblem("unavailable")
                return response, _bounded_body(response, deadline) if status == 200 else b""
        except (OSError, HTTPException):
            raise MagisterProblem("unavailable") from None

    def extract_oidc_config(self, js: str) -> dict[str, Any]:
        config = super().extract_oidc_config(js)
        self._callback = _url(config["redirect_uri"], self._host)
        if self._callback.fragment:
            raise MagisterProblem("denied")
        return config

    def httpredirurl(self, url: str, data: bytes | None = None) -> tuple[str, bytes]:
        if data is not None:
            raise MagisterProblem("denied")
        callback = self._callback
        for _ in range(7):
            _url(url, _ACCOUNT_HOST)
            response, raw = self._read_response(Request(url))
            if response.code == 200:
                return url, raw
            location = response.headers.get("Location")
            if not isinstance(location, str) or not location:
                raise MagisterProblem("malformed")
            target = urljoin(url, location)
            if callback is not None and urlsplit(target).netloc == self._host:
                parts = _url(target, self._host)
                if (parts.path, parts.query) != (callback.path, callback.query):
                    raise MagisterProblem("denied")
                # The fragment contains the bearer. Stop before contacting the callback.
                return target, b""
            url = target
        raise MagisterProblem("unavailable")


def sign_in(
    school: str,
    username: str,
    password: str,
    one_time_code: Callable[[], str],
    *,
    https_handler: HTTPSHandler | None = None,
    clock: Callable[[], datetime] = lambda: datetime.now(UTC),
) -> MagisterSession:
    if not username or not password or len(username) > 320 or len(password) > 1024:
        raise MagisterProblem("invalid_input")
    host = school_host(school)
    try:
        client = _AccountTransport(host, one_time_code, https_handler)
        if not client.login(username, password):
            raise MagisterProblem("auth_required")
        token: str = client.access_token
        return MagisterSession(school, token, _expiry(client.login_response, token, clock()))
    except _RateLimitReached as error:
        raise MagisterProblem("rate_limited", error.seconds) from None
    except AuthCodeError:
        raise MagisterProblem("unsupported") from None
    except (AttributeError, IndexError, KeyError, TypeError, ValueError, RecursionError):
        raise MagisterProblem("malformed") from None


class _SchoolTransport(Magister):
    def __init__(self, session: MagisterSession, opener: OpenerDirector | None):
        self._host = school_host(session.school)
        super().__init__(
            SimpleNamespace(
                xsrftoken=None,
                accesstoken=session.access_token,
                schoolserver=self._host,
                magisterserver="accounts.magister.net",
                json=True,
                debug=False,
            )
        )
        self.opener = (
            opener if opener is not None else build_opener(ProxyHandler({}), _NoRedirect())
        )

    def _read_response(self, req: Request, **_kwargs: Any) -> tuple[Any, bytes]:
        target = urlsplit(req.full_url)
        if (
            req.get_method() != "GET"
            or target.scheme != "https"
            or target.netloc != self._host
            or not target.path.startswith("/api/")
            or target.fragment
        ):
            raise MagisterProblem("denied")

        deadline = monotonic() + 10
        try:
            response = self.opener.open(req, timeout=5)
        except HTTPError as error:
            response = error
        with response:
            status = response.code
            if status == 401:
                raise MagisterProblem("auth_required")
            if status == 403:
                raise MagisterProblem("permission_denied")
            if status == 404:
                raise MagisterProblem("unsupported")
            if status == 429:
                raise MagisterProblem(
                    "rate_limited", _retry_after(response.headers.get("Retry-After", ""))
                )
            if status not in (200, 400):
                raise MagisterProblem("unavailable")
            if response.geturl() != req.full_url:
                raise MagisterProblem("unavailable")
            raw = _bounded_body(response, deadline)
            if status == 400:
                try:
                    message = json.loads(raw)
                except (ValueError, RecursionError):
                    message = raw.decode("utf-8", "ignore")
                if (
                    isinstance(message, str)
                    and message.strip().lower() in SESSION_EXPIRED_RESPONSES
                ):
                    raise MagisterProblem("auth_required")
                raise MagisterProblem("malformed")
            return response, raw

    def get(self, *parts: str, query: Mapping[str, str] | None = None) -> dict[str, Any]:
        url = f"https://{self._host}/api/{'/'.join(parts)}"
        if query is not None:
            url += f"?{urlencode(query)}"
        try:
            result = self.httpreq(url)
        except _RateLimitReached as error:
            raise MagisterProblem("rate_limited", error.seconds) from None
        except (OSError, URLError, HTTPException):
            raise MagisterProblem("unavailable") from None
        except (ValueError, RecursionError):
            raise MagisterProblem("malformed") from None
        if isinstance(result, str) and result.strip().lower() in SESSION_EXPIRED_RESPONSES:
            raise MagisterProblem("auth_required")
        if not isinstance(result, dict):
            raise MagisterProblem("malformed")
        error_type = result.get("Fouttype") or result.get("fouttype")
        if isinstance(error_type, str) and error_type.casefold() == "onvoldoendeprivileges":
            raise MagisterProblem("permission_denied")
        if error_type or result.get("error"):
            raise MagisterProblem("malformed")
        return result


@dataclass(frozen=True)
class ParentChild:
    student_id: str
    label: str


def _source_id(value: object) -> str:
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        raise MagisterProblem("malformed")
    result = str(value)
    if not _IDENTIFIER.fullmatch(result):
        raise MagisterProblem("malformed")
    return result


def _rows(
    payload: dict[str, Any], *, maximum: int = _MAX_ITEMS, key: str = "Items"
) -> list[dict[str, Any]]:
    items = payload.get(key)
    if not isinstance(items, list) or not all(isinstance(item, dict) for item in items):
        raise MagisterProblem("malformed")
    total = payload.get("TotalCount", payload.get("totalCount"))
    if total is not None and (type(total) is not int or total < len(items)):
        raise MagisterProblem("malformed")
    if (
        len(items) > maximum
        or payload.get("NextLink")
        or payload.get("nextLink")
        or payload.get("@odata.nextLink")
        or payload.get("next")
        or (total is not None and total > len(items))
    ):
        raise MagisterProblem("partial")
    return items


class MagisterSource:
    """Discover the parent's children, then request the approved child scopes."""

    def __init__(
        self,
        session: MagisterSession,
        identity_key: bytes,
        *,
        opener: OpenerDirector | None = None,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        if len(identity_key) < 32:
            raise ValueError("Magister identity mapping requires a private 32-byte key")
        self._session = session
        self._key = identity_key
        self._clock = clock
        self._transport = _SchoolTransport(session, opener)
        self._children: dict[str, str] = {}
        self._auth_required = False

    def _id(self, *parts: str) -> str:
        value = "\0".join((self._session.school, *parts))
        return hmac.new(self._key, value.encode(), hashlib.sha256).hexdigest()[:32]

    def _get(self, *path: str, query: Mapping[str, str] | None = None) -> dict[str, Any]:
        if self._auth_required or self._clock() >= self._session.expires_at:
            self._children.clear()
            self._auth_required = True
            raise MagisterProblem("auth_required")
        try:
            return self._transport.get(*path, query=query)
        except MagisterProblem as error:
            if error.status == "auth_required":
                self._children.clear()
                self._auth_required = True
            raise

    def _account_id(self) -> str:
        account = self._get("account").get("Persoon")
        if not isinstance(account, dict):
            raise MagisterProblem("malformed")
        return _source_id(account.get("Id"))

    def check_account(self) -> None:
        """Check the account endpoint without walking the household."""
        self._account_id()

    def discover_children(self) -> tuple[ParentChild, ...]:
        self._children.clear()
        parent = self._account_id()
        children = _rows(self._get("personen", parent, "kinderen"), maximum=32)
        profiles: list[ParentChild] = []
        mapped: dict[str, str] = {}
        for child in children:
            source_id = _source_id(child.get("Id"))
            identifier = self._id("student", parent, source_id)
            if source_id == parent or identifier in mapped:
                raise MagisterProblem("malformed")
            values = [child.get(key) for key in ("Roepnaam", "Tussenvoegsel", "Achternaam")]
            label = " ".join(
                " ".join(value.split())
                for value in values
                if isinstance(value, str) and value.strip()
            )
            if not label or len(label) > 160:
                raise MagisterProblem("malformed")
            mapped[identifier] = source_id
            profiles.append(ParentChild(identifier, label))
        self._children = mapped
        return tuple(sorted(profiles, key=lambda profile: (profile.label, profile.student_id)))

    def snapshot(
        self,
        student_id: str,
        categories: Set[str],
        start: date,
        end: date,
        *,
        collection: Mapping[str, Set[str]],
        authorize: Callable[[], bool] = lambda: True,
    ) -> dict[str, Snapshot]:
        source_id = self._children.get(student_id)
        granted = collection.get(student_id, frozenset())
        allowed = categories & granted
        results = {category: Snapshot("denied") for category in categories - allowed}
        requested = allowed & set(CATEGORIES)
        results.update({category: Snapshot("unsupported") for category in allowed - requested})
        if not requested:
            return results
        if self._auth_required or self._clock() >= self._session.expires_at:
            self._children.clear()
            self._auth_required = True
            return results | {category: Snapshot("auth_required") for category in requested}
        if source_id is None:
            return results | {category: Snapshot("denied") for category in requested}
        if not 1 <= (end - start).days <= 31:
            return results | {category: Snapshot("invalid_input") for category in requested}

        calendar = requested & CALENDAR_SCOPE
        if calendar:
            if CALENDAR_SCOPE <= granted:
                results.update(
                    self._calendar_snapshots(student_id, source_id, calendar, start, end, authorize)
                )
            else:
                results.update({category: Snapshot("denied") for category in calendar})
        extras = requested - CALENDAR_SCOPE
        for category in sorted(extras):
            stopped = next(
                (
                    section
                    for section in results.values()
                    if section.status in ("auth_required", "rate_limited")
                ),
                None,
            )
            if stopped is not None:
                results[category] = stopped
                continue
            try:
                results[category] = self._extra_snapshot(
                    student_id, source_id, category, start, end, authorize
                )
            except MagisterProblem as error:
                results[category] = Snapshot(
                    error.status, retry_after_seconds=error.retry_after_seconds
                )
            except (ValueError, OverflowError):
                results[category] = Snapshot("malformed")
        return results

    def _calendar_snapshots(
        self,
        student_id: str,
        source_id: str,
        requested: Set[str],
        start: date,
        end: date,
        authorize: Callable[[], bool],
    ) -> dict[str, Snapshot]:
        params = _dates(start, end)
        path = ("personen", source_id)
        if not authorize():
            return dict.fromkeys(requested, Snapshot("denied"))
        try:
            rows = _rows(self._get(*path, "afspraken", query=params))
        except MagisterProblem as error:
            return dict.fromkeys(
                requested, Snapshot(error.status, retry_after_seconds=error.retry_after_seconds)
            )

        results: dict[str, Snapshot] = {}
        changes: list[dict[str, Any]] = []
        if "schedule" in requested:
            if not authorize():
                return results | {category: Snapshot("denied") for category in requested}
            try:
                changes = _rows(self._get(*path, "roosterwijzigingen", query=params))
            except MagisterProblem as error:
                if error.status == "auth_required":
                    return results | {category: Snapshot("auth_required") for category in requested}
                results["schedule"] = Snapshot(
                    error.status, retry_after_seconds=error.retry_after_seconds
                )

        for category in sorted(requested - results.keys()):
            try:
                records = self._calendar_records(student_id, category, rows, changes, start, end)
                results[category] = Snapshot("ok", records)
            except (ValueError, OverflowError):
                results[category] = Snapshot("malformed")
            except MagisterProblem as error:
                results[category] = Snapshot(error.status)
        return results

    def _extra_snapshot(
        self,
        student_id: str,
        source_id: str,
        category: str,
        start: date,
        end: date,
        authorize: Callable[[], bool],
    ) -> Snapshot:
        def get(*path: str, query: Mapping[str, str] | None = None) -> dict[str, Any]:
            if not authorize():
                raise MagisterProblem("denied")
            return self._get(*path, query=query)

        today = self._clock().astimezone(TIMEZONE).date()
        person = ("personen", source_id)
        if category == "grades":
            enrollments = _rows(get(*person, "aanmeldingen"), maximum=32)
            active = sorted(
                (opened, closed, _source_id(row.get("Id")), _plain(row.get("Lesperiode"), 40))
                for row in enrollments
                if (opened := _source_day(row.get("Start")))
                <= today
                <= (closed := _source_day(row.get("Einde")))
            )
            if not active:
                return Snapshot("unsupported")
            first, _, enrollment, period = active[-1]
            if len(active) > 1 and active[-2][0] == first:
                return Snapshot("partial")
            last = today + timedelta(days=1)
            rows = _rows(get("aanmeldingen", enrollment, "cijfers"), key="items")
            grades = []
            for row in rows:
                record = self._grade_record(student_id, enrollment, period, row, first, last)
                if record is not None:
                    grades.append(record)
            return Snapshot("ok", grades, coverage=(first, last))

        if category == "study_guides":
            path = ("leerlingen", source_id, "studiewijzers")
            deadline = monotonic() + 15
            guides = _rows(get(*path), maximum=24)
            end = today + timedelta(days=366)
            records: list[Record] = []
            for guide in guides:
                if monotonic() >= deadline:
                    return Snapshot("unavailable")
                identifier = _source_id(guide.get("Id"))
                detail = get(*path, identifier)
                first = _source_day(detail.get("Van"))
                last = _source_day(detail.get("TotEnMet"))
                if last < first:
                    raise ValueError("Invalid study guide dates")
                if not start <= last < end:
                    continue
                parts = _rows(_object(detail.get("Onderdelen")), maximum=100)
                description = " ".join(
                    text
                    for part in parts
                    for text in (
                        _plain(part.get("Titel"), 160),
                        _plain(part.get("Omschrijving"), 1000),
                    )
                    if text
                )
                records.append(
                    {
                        "id": self._id(category, student_id, identifier),
                        "date": last.isoformat(),
                        "subject": _subject(detail) if "Vak" in detail else _subject(guide),
                        "period": f"{first.isoformat()} to {last.isoformat()}",
                        "title": _plain(detail.get("Titel"), 160) or "Study guide",
                        "description": description[:1000],
                    }
                )
            return Snapshot("ok", records, coverage=(start, end))

        endpoint = "opdrachten"
        params = None
        if category == "attendance":
            endpoint = "absenties"
            end = min(end, today + timedelta(days=1))
            if start >= end:
                return Snapshot("invalid_input")
            params = _dates(start, end)
        records = []
        for row in _rows(get(*person, endpoint, query=params)):
            if category == "attendance":
                day = _source_day(row.get("Start"))
                if not start <= day < end:
                    continue
                record = {
                    "subject": _subject(_object(row.get("Afspraak"))),
                    "status": "late" if str(row.get("Code", "")).casefold() == "tl" else "absent",
                }
            else:
                due = _optional_time(row.get("InleverenVoor"))
                if due is None:
                    continue
                day = due.astimezone(TIMEZONE).date()
                if not start <= day < end:
                    continue
                record = {
                    "subject": _subject(row),
                    "title": _plain(row.get("Titel"), 160) or "Assignment",
                    "due_at": due.isoformat(),
                    "status": _assignment_status(row),
                }
            record.update(
                id=self._id(category, student_id, _source_id(row.get("Id"))),
                date=day.isoformat(),
            )
            records.append(record)
        return Snapshot("ok", records, coverage=(start, end))

    def _grade_record(
        self,
        student_id: str,
        enrollment: str,
        period: str,
        row: dict[str, Any],
        first: date,
        last: date,
    ) -> Record | None:
        mark = _plain(row.get("waarde"), 24)
        numeric_mark = _number(mark)
        value = _number(row.get("cijferGetal"))
        if numeric_mark is not None:
            value = numeric_mark
        elif mark and value == 0:
            value = None
        if not mark and value is None:
            return None
        day = _source_day(row.get("ingevoerdOp"))
        if not first <= day < last:
            return None
        column = _object(row.get("kolom"))
        name = _plain(column.get("naam"), 80)
        identifier = row.get("id") or row.get("cijferId") or column.get("id")
        key = _source_id(identifier) if identifier is not None else name
        if not key:
            raise ValueError("Missing grade identifier")
        subject = _object(row.get("vak"))
        prefix = re.match(r"[a-z]+", name, re.IGNORECASE)
        counts = row.get("teltMee")
        return {
            "id": self._id("grade", student_id, enrollment, key),
            "date": day.isoformat(),
            "subject": _plain(subject.get("omschrijving") or subject.get("code"), 80)
            or (prefix.group().lower() if prefix else "Unknown subject"),
            "period": _plain(_object(column.get("periode")).get("code"), 40)
            or period
            or "Current school year",
            "grade": value,
            "mark": mark or None,
            "scale_max": None,
            "weight": _number(column.get("weegfactor")),
            "counts_toward_average": counts if isinstance(counts, bool) else None,
        }

    def _calendar_records(
        self,
        student_id: str,
        category: str,
        rows: list[dict[str, Any]],
        changes: list[dict[str, Any]],
        start: date,
        end: date,
    ) -> tuple[Record, ...]:
        records: dict[str, Record] = {}
        feeds = (rows, changes) if category == "schedule" else (rows,)
        for feed in feeds:
            seen: set[str] = set()
            for row in feed:
                info = row.get("InfoType", 0)
                if type(info) is not int or info not in AFSPRAAK_INFO_TYPE:
                    raise MagisterProblem("malformed")
                if (
                    category == "homework"
                    and info != 1
                    or category == "tests"
                    and info not in _TEST_TYPES
                ):
                    continue
                if category == "schedule":
                    kind = row.get("Type")
                    if type(kind) is not int or kind not in AFSPRAAK_TYPE:
                        raise MagisterProblem("malformed")
                    if kind != 13:
                        continue
                source_id = _source_id(row.get("Id"))
                if source_id in seen:
                    raise MagisterProblem("malformed")
                seen.add(source_id)
                identifier = self._id("appointment", student_id, source_id)
                starts = _time(row.get("Start") or row.get("Datum"))
                day = starts.astimezone(TIMEZONE).date()
                if not start <= day < end:
                    raise MagisterProblem("partial")
                if category == "schedule":
                    ends = _time(row.get("Eind") or row.get("Einde"))
                    if ends < starts:
                        raise MagisterProblem("malformed")
                    state = row.get("Status", 0)
                    if type(state) is not int or not 0 <= state <= 10:
                        raise MagisterProblem("malformed")
                    title = _plain(row.get("Omschrijving"), 160) or "Lesson"
                    records[identifier] = {
                        "id": identifier,
                        "date": day.isoformat(),
                        "subject": _subject(row),
                        "starts_at": starts.isoformat(),
                        "ends_at": ends.isoformat(),
                        "title": title,
                        "status": (
                            "cancelled"
                            if state in (4, 5)
                            else "moved"
                            if state in (9, 10)
                            else "scheduled"
                        ),
                    }
                    continue
                title = _plain(row.get("Inhoud"), 160) or _plain(row.get("Omschrijving"), 160)
                record: Record = {
                    "id": identifier,
                    "date": day.isoformat(),
                    "subject": _subject(row),
                    "due_at": starts.isoformat(),
                    "title": title or AFSPRAAK_INFO_TYPE[info],
                }
                if category == "homework":
                    completed = row.get("Afgerond")
                    if completed is not None and type(completed) is not bool:
                        raise MagisterProblem("malformed")
                    record["completed"] = completed
                else:
                    record.update(
                        kind=AFSPRAAK_INFO_TYPE[info], description=_plain(row.get("Inhoud"), 1000)
                    )
                records[identifier] = record
        if len(records) > _MAX_ITEMS:
            raise MagisterProblem("partial")
        return tuple(records.values())


def _dates(start: date, end: date) -> dict[str, str]:
    # Magister date queries use an inclusive end.
    return {"van": start.isoformat(), "tot": (end - timedelta(days=1)).isoformat()}


def _object(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _source_day(value: object) -> date:
    if not isinstance(value, str):
        raise ValueError("Missing source date")
    if "T" not in value:
        return date.fromisoformat(value)
    instant = datetime.fromisoformat(value)
    return (
        instant.astimezone(TIMEZONE).date() if instant.utcoffset() is not None else instant.date()
    )


def _number(value: object) -> float | None:
    if isinstance(value, str) and re.fullmatch(r"[0-9]+(?:[,.][0-9]+)?", value.strip()):
        value = float(value.replace(",", "."))
    if isinstance(value, (float, int)) and not isinstance(value, bool) and 0 <= value <= 1_000_000:
        return float(value)
    return None


def _optional_time(value: object) -> datetime | None:
    if value in (None, "") or (isinstance(value, str) and value.startswith("0001-01-01")):
        return None
    return _time(value)


def _assignment_status(row: dict[str, Any]) -> str:
    if row.get("OpnieuwInleveren") is True and row.get("Afgesloten") is not True:
        return "open"
    if _optional_time(row.get("BeoordeeldOp")) is not None:
        return "graded"
    if row.get("Afgesloten") is True:
        return "closed"
    if _optional_time(row.get("IngeleverdOp")) is not None:
        return "submitted"
    if row.get("MagInleveren") is True or (
        row.get("MagInleveren") is not False and "IngeleverdOp" in row
    ):
        return "open"
    return "unknown"


def _time(value: object) -> datetime:
    if not isinstance(value, str):
        raise ValueError("Missing calendar time")
    instant = datetime.fromisoformat(value)
    if instant.utcoffset() is None:
        raise ValueError("Calendar time needs an offset")
    return instant.astimezone(UTC)


class _Text(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.parts: list[str] = []
        self.hidden = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in {"script", "style", "template"}:
            self.hidden += 1
        elif not self.hidden and tag in {"br", "li", "p", "div"}:
            self.parts.append(" ")

    def handle_endtag(self, tag: str) -> None:
        if tag in {"script", "style", "template"} and self.hidden:
            self.hidden -= 1
        elif not self.hidden and tag in {"li", "p", "div"}:
            self.parts.append(" ")

    def handle_data(self, data: str) -> None:
        if not self.hidden:
            self.parts.append(data)


def _plain(value: object, limit: int) -> str:
    if not isinstance(value, str):
        return ""
    parser = _Text()
    parser.feed(value[:8192])
    parser.close()
    return " ".join("".join(parser.parts).split())[:limit]


def _subject(row: dict[str, Any]) -> str:
    direct = row.get("Vak")
    if isinstance(direct, dict):
        direct = direct.get("Naam")
    if name := _plain(direct, 80):
        return name
    subjects = row.get("Vakken")
    if isinstance(subjects, list):
        for subject in subjects:
            if isinstance(subject, dict) and (name := _plain(subject.get("Naam"), 80)):
                return name
    return "Unknown subject"
