"""Password-protected local administration."""

from __future__ import annotations

import secrets
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from html import escape
from ipaddress import ip_address
from time import monotonic
from urllib.parse import SplitResult, parse_qs, urlsplit

from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import HTMLResponse, RedirectResponse, Response
from starlette.routing import Route

from .core import Store

COOKIE = "magister_admin"
SESSION_SECONDS = 30 * 60
MAX_FORM_BYTES = 8192
DEFAULT_ADMIN_PASSWORD = "admin"
HEADERS = {
    "Cache-Control": "no-store",
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'self'; form-action 'self'; "
        "base-uri 'none'; frame-ancestors 'none'"
    ),
    "Referrer-Policy": "same-origin",
    "X-Content-Type-Options": "nosniff",
}
STYLE = """
* { box-sizing: border-box }
body { margin: 0; background: #f1f3eb; color: #172a26; font: 16px/1.5 system-ui, sans-serif }
main { width: min(100% - 2rem, 54rem); margin: clamp(2rem, 6vw, 5rem) auto }
header { border-bottom: 1px solid #cbd4c8; margin-bottom: 1.5rem; padding-bottom: 1rem }
h1 { font-size: clamp(2rem, 6vw, 3.5rem); letter-spacing: -.05em; margin: 0 }
h2 { font-size: 1.3rem; margin-block: 0 .6rem }
h3 { margin: .25rem 0 .5rem; font-size: 1rem }
p { margin: .5rem 0 1rem }
section { background: #fff; padding: 1.25rem; border: 1px solid #cbd4c8; border-radius: .6rem;
          margin: 1rem 0 }
section > form + form { margin-top: 1rem }
fieldset { border: 1px solid #cbd4c8; margin: 1rem 0; min-width: 0; border-radius: .3rem }
legend { font-weight: 650 }
.row { display: flex; gap: .75rem; align-items: baseline; flex-wrap: wrap }
.grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 15rem), 1fr));
        gap: 1rem }
label { display: block; min-height: 1.75rem }
input { font: inherit; margin-right: .25rem; accent-color: #1b5445 }
input[type=password], input[type=number] { padding: .5rem; border: 1px solid #788e83;
                                         border-radius: .25rem; max-width: 100% }
button { font: inherit; font-weight: 650; color: white; background: #1b5445; padding: .48rem .85rem;
         border: 1px solid transparent; border-radius: .3rem; cursor: pointer }
button.secondary { background: white; color: #1b5445; border-color: #1b5445 }
button.danger { background: #8c2826 }
:focus-visible { outline: 3px solid #956410; outline-offset: 3px }
table { width: 100%; text-align: left; border-collapse: collapse }
td, th { padding: .35rem; border-bottom: 1px solid #e3e8e0; overflow-wrap: anywhere }
.notice { padding: .65rem; background: #fff3d4; color: #513704; border-radius: .25rem }
.muted { color: #435b51 }
"""


@dataclass(frozen=True)
class AdminSession:
    csrf: str
    expires: float


def _page(content: str, *, status_code: int = 200) -> HTMLResponse:
    return HTMLResponse(
        '<!doctype html><html lang="en"><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        '<title>Magister MCP administration</title><link rel="stylesheet" href="/admin.css">'
        "<body><main><header><h1>Magister MCP</h1>"
        f'<p class="muted">Local administration</p></header>{content}'
        "</main></body></html>",
        status_code=status_code,
    )


def _notice(message: str) -> str:
    return f'<p class="notice" role="status">{escape(message)}</p>' if message else ""


def _login(message: str = "", *, status_code: int = 200) -> Response:
    return _page(
        f"<section><h2>Sign in</h2>{_notice(message)}"
        '<form method="post" action="/login">'
        '<label for="password">Admin password</label><div class="row">'
        '<input id="password" name="password" type="password" maxlength="160" '
        'autocomplete="current-password" required><button>Sign in</button></div>'
        "</form></section>",
        status_code=status_code,
    )


def _hidden(name: str, value: str) -> str:
    return f'<input type="hidden" name="{escape(name)}" value="{escape(value)}">'


def _checkbox(name: str, label: str, checked: bool = False) -> str:
    marker = " checked" if checked else ""
    return (
        f'<label><input type="checkbox" name="{escape(name)}" value="1"{marker}> '
        f"{escape(label)}</label>"
    )


def _label(category: str) -> str:
    return category.replace("_", " ").capitalize()


def _dashboard(store: Store, csrf: str, message: str = "", *, status_code: int = 200) -> Response:
    state = store.admin_state()
    csrf_input = _hidden("csrf", csrf)
    students = state["students"]
    labels = {student["student_id"]: student["label"] for student in students}
    scope = []
    for student in students:
        student_id = student["student_id"]
        columns = []
        fields = [("collect", "Collect into the cache"), ("disclose", "Share over MCP")]
        for field, title in fields:
            calendar = set(store.calendar_categories) if field == "collect" else set()
            choices = "".join(
                _checkbox(
                    f"{field}.{student_id}.{category}", _label(category), category in student[field]
                )
                for category in store.categories
                if category not in calendar
            )
            if calendar:
                choices = (
                    _checkbox(
                        f"collect.{student_id}.calendar",
                        "Calendar, including lessons, homework and tests",
                        calendar <= set(student[field]),
                    )
                    + choices
                )
            columns.append(f"<div><h3>{title}</h3>{choices}</div>")
        scope.append(
            f"<fieldset><legend>{escape(student['label'])}</legend>"
            f'<div class="grid">{"".join(columns)}</div></fieldset>'
        )
    rows = "".join(
        f"<tr><td>{escape(labels[section['student_id']])}</td>"
        f"<td>{escape(_label(section['category']))}</td>"
        f"<td>{escape(section['status'])}</td>"
        f"<td>{section['record_count']}</td>"
        f"<td>{escape(section['last_successful_sync_at'] or '—')}</td></tr>"
        for section in state["sections"]
    )
    table = (
        '<table><thead><tr><th scope="col">Student</th><th scope="col">Category</th>'
        '<th scope="col">State</th><th scope="col">Cached records</th>'
        '<th scope="col">Last success (UTC)</th></tr></thead>'
        f"<tbody>{rows}</tbody></table>"
        if rows
        else "<p>The calendar preview appears after the first successful download.</p>"
    )
    upcoming = "".join(
        f"<tr><td>{escape(row['date'])}</td><td>{escape(row['label'])}</td>"
        f"<td>{escape(_label(row['category']))}</td><td>{escape(row['subject'] or '')}</td>"
        f"<td>{escape(row['title'] or '')}</td></tr>"
        for row in state["preview"]
    )
    preview = (
        '<section><h2>Next seven days</h2><table><thead><tr><th scope="col">Date</th>'
        '<th scope="col">Student</th><th scope="col">Category</th><th scope="col">Subject</th>'
        f'<th scope="col">Item</th></tr></thead><tbody>{upcoming}</tbody></table></section>'
        if upcoming
        else ""
    )
    return _page(
        f"{_notice(message)}<section><h2>Access and retention</h2>"
        "<p>Collection fills the local cache. Sharing requires both permissions for a category.</p>"
        f'<form method="post" action="/policy">{csrf_input}'
        f"{_hidden('revision', str(state['policy_revision']))}"
        f'{"".join(scope)}<label for="retention">Change and historical record retention (days)</label>'
        f'<div class="row"><input id="retention" name="retention" type="number" min="1" '
        f'max="365" value="{state["retention_days"]}" required><button>Save access</button></div>'
        "</form></section><section><h2>Synchronization</h2>"
        f"<p>Magister account · {escape(_label(state['source_state']))}</p>"
        f"<p>Next eligible scheduled attempt (UTC) · {escape(state['next_sync_at'] or 'Pending')}</p>{table}"
        f'<form method="post" action="/refresh">{csrf_input}'
        '<button class="secondary">Refresh Magister</button></form></section>'
        f"{preview}"
        "<section><h2>Delete cached data</h2>"
        "<p>Deleting a scope removes its cached records and changes and clears its permissions. "
        "Copies previously shared over MCP can remain outside this installation.</p>"
        f'<form method="post" action="/purge">{csrf_input}<div class="row">'
        '<label>Student <select name="student"><option value="">All students</option>'
        + "".join(
            f'<option value="{escape(key)}">{escape(label)}</option>'
            for key, label in labels.items()
        )
        + '</select></label><label>Category <select name="category"><option value="">All categories</option>'
        + "".join(
            f'<option value="{category}">{_label(category)}</option>'
            for category in store.categories
        )
        + "</select></label></div>"
        + _checkbox("confirm", "Confirm deletion of the selected data")
        + '<button class="danger">Delete cached data</button></form></section>'
        f'<form method="post" action="/logout">{csrf_input}<button class="secondary">Sign out</button></form>',
        status_code=status_code,
    )


def _private_host(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        address = ip_address(host)
    except ValueError:
        return False
    return address.is_private and not address.is_unspecified


def _parse_origin(origin: str) -> SplitResult | None:
    try:
        parsed = urlsplit(origin)
        parsed.port  # Reject malformed and out-of-range ports.
        if (
            parsed.scheme in {"http", "https"}
            and parsed.hostname
            and parsed.username is None
            and origin == f"{parsed.scheme}://{parsed.netloc}"
        ):
            return parsed
    except ValueError:
        pass
    return None


def create_admin_app(
    store: Store,
    password: str,
    *,
    origin: str | None = None,
    refresh: Callable[[], bool] = lambda: False,
) -> Starlette:
    configured_origin = _parse_origin(origin) if origin else None
    if origin and (
        configured_origin is None
        or (
            configured_origin.scheme == "http"
            and not _private_host(configured_origin.hostname or "")
        )
    ):
        raise ValueError("Admin origin must use a private IP for HTTP or use HTTPS")
    if not password or len(password) > 160:
        raise ValueError("Admin password must contain 1 to 160 characters")
    password_bytes = password.encode()
    sessions: dict[str, AdminSession] = {}
    failed_logins: deque[float] = deque()

    def session_for(request: Request) -> AdminSession | None:
        now = monotonic()
        for key in [key for key, session in sessions.items() if session.expires <= now]:
            del sessions[key]
        return sessions.get(request.cookies.get(COOKIE, ""))

    async def home(request: Request) -> Response:
        session = session_for(request)
        return await run_in_threadpool(_dashboard, store, session.csrf) if session else _login()

    async def stylesheet(_request: Request) -> Response:
        return Response(STYLE, media_type="text/css")

    async def action(request: Request) -> Response:
        if request.headers.getlist("origin") != [request.state.admin_origin]:
            return _page("<p>Invalid origin.</p>", status_code=403)
        if (
            request.headers.get("content-type", "").split(";", 1)[0]
            != "application/x-www-form-urlencoded"
        ):
            return _page("<p>Invalid form.</p>", status_code=415)
        body = bytearray()
        async for chunk in request.stream():
            if len(body) + len(chunk) > MAX_FORM_BYTES:
                return _page("<p>Form is too large.</p>", status_code=413)
            body.extend(chunk)
        try:
            values = parse_qs(
                body.decode(), keep_blank_values=True, max_num_fields=100, errors="strict"
            )
            if any(len(entries) != 1 for entries in values.values()):
                raise ValueError("Duplicate form field")
        except ValueError:
            return _page("<p>Invalid form.</p>", status_code=400)
        form = {key: entries[0] for key, entries in values.items()}
        operation = request.path_params["operation"]
        if operation == "login":
            now = monotonic()
            while failed_logins and failed_logins[0] <= now - 300:
                failed_logins.popleft()
            if len(failed_logins) >= 5:
                return _login("Too many attempts. Try again in five minutes.", status_code=429)
            if not secrets.compare_digest(form.get("password", "").encode(), password_bytes):
                failed_logins.append(now)
                return _login("Incorrect admin password.", status_code=401)
            failed_logins.clear()
            session_for(request)
            sessions.pop(request.cookies.get(COOKIE, ""), None)
            if len(sessions) >= 16:
                del sessions[next(iter(sessions))]
            session_key = secrets.token_urlsafe(32)
            sessions[session_key] = AdminSession(secrets.token_urlsafe(32), now + SESSION_SECONDS)
            response = RedirectResponse("/", 303)
            response.set_cookie(
                COOKIE,
                session_key,
                max_age=SESSION_SECONDS,
                httponly=True,
                samesite="strict",
                secure=request.state.admin_origin.startswith("https://"),
            )
            return response

        session = session_for(request)
        if not session:
            return _login("Sign in to continue.", status_code=401)
        if not secrets.compare_digest(form.get("csrf", "").encode(), session.csrf.encode()):
            return _page("<p>Invalid form token.</p>", status_code=403)
        if operation == "logout":
            sessions.pop(request.cookies.get(COOKIE, ""), None)
            response = RedirectResponse("/", 303)
            response.delete_cookie(
                COOKIE,
                httponly=True,
                samesite="strict",
                secure=request.state.admin_origin.startswith("https://"),
            )
            return response

        def update() -> Response:
            try:
                match operation:
                    case "policy":
                        scopes: dict[str, dict[str, set[str]]] = {"collect": {}, "disclose": {}}
                        for field, value in form.items():
                            if value == "1" and field.startswith(("collect.", "disclose.")):
                                kind, student, category = field.split(".")
                                categories = scopes[kind].setdefault(student, set())
                                if (
                                    kind == "collect"
                                    and category == "calendar"
                                    and store.calendar_categories
                                ):
                                    categories.update(store.calendar_categories)
                                else:
                                    categories.add(category)
                        store.set_policy(
                            scopes["collect"],
                            scopes["disclose"],
                            int(form["retention"]),
                            expected_revision=int(form["revision"]),
                        )
                        if scopes["collect"]:
                            refresh()
                        notice = "Access settings saved."
                    case "refresh":
                        notice = (
                            "Magister refresh queued."
                            if refresh()
                            else "Magister refresh is unavailable. Check the connection and restart the app."
                        )
                    case "purge":
                        if form.get("confirm") != "1":
                            return _dashboard(
                                store, session.csrf, "Confirm deletion first.", status_code=400
                            )
                        store.purge(
                            student_id=form.get("student") or None,
                            category=form.get("category") or None,
                        )
                        notice = "Selected cached data deleted."
                    case _:
                        return _page("<p>Page unavailable.</p>", status_code=404)
            except (KeyError, ValueError):
                return _dashboard(
                    store,
                    session.csrf,
                    "Settings changed or the selection is invalid. Review and retry.",
                    status_code=409,
                )
            return _dashboard(store, session.csrf, notice)

        return await run_in_threadpool(update)

    app = Starlette(
        routes=[
            Route("/", home),
            Route("/admin.css", stylesheet),
            Route("/{operation}", action, methods=["POST"]),
        ]
    )

    async def protect(request: Request, call_next: RequestResponseEndpoint) -> Response:
        hosts = request.headers.getlist("host")
        expected = None
        if len(hosts) == 1:
            host = hosts[0].lower()
            if configured_origin is not None:
                if host == configured_origin.netloc.lower():
                    expected = configured_origin.geturl().lower()
            else:
                local_origin = _parse_origin(f"{request.scope['scheme']}://{host}")
                if local_origin is not None and _private_host(local_origin.hostname or ""):
                    expected = local_origin.geturl()
        if request.client is None or not _private_host(request.client.host):
            response: Response = _page(
                "<p>Administration is available on the local network.</p>", status_code=403
            )
        elif expected is None:
            response = _page("<p>Invalid administration host.</p>", status_code=400)
        else:
            request.state.admin_origin = expected
            response = await call_next(request)
        response.headers.update(HEADERS)
        return response

    app.add_middleware(BaseHTTPMiddleware, dispatch=protect)
    return app
