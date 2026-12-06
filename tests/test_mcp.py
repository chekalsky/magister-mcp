import asyncio
from datetime import UTC, datetime
from pathlib import Path
from secrets import token_urlsafe
from typing import Any

from httpx2 import ASGITransport, AsyncClient
from jsonschema import Draft202012Validator
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from starlette.testclient import TestClient

from magister_mcp.core import CATEGORIES
from magister_mcp.mcp_app import create_mcp_app
from tests.demo_fixture import FixtureStore as Store

PROTOCOL = "2025-11-25"
HEADERS = {
    "Accept": "application/json, text/event-stream",
    "MCP-Protocol-Version": PROTOCOL,
}


def rpc(
    client: TestClient, token: str, method: str, params: dict[str, Any] | None = None
) -> dict[str, Any]:
    message = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}
    response = client.post(
        "/mcp", headers={**HEADERS, "Authorization": f"Bearer {token}"}, json=message
    )
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    body: dict[str, Any] = response.json()
    assert "error" not in body, body
    result: dict[str, Any] = body["result"]
    return result


def test_transport_requires_bearer_and_isolates_routes(tmp_path: Path) -> None:
    token = token_urlsafe(32)
    store = Store(tmp_path / "cache.sqlite3")
    app = create_mcp_app(store, token, allowed_hosts=("testserver", "localhost"))
    valid = {"Authorization": f"Bearer {token}"}
    with TestClient(app) as client:
        assert client.post("/mcp", json={}).status_code == 401
        assert (
            client.post("/mcp", headers={"Authorization": "Bearer wrong"}, json={}).status_code
            == 401
        )
        assert (
            client.post(
                "/mcp", headers={**valid, "Host": "unexpected.example"}, json={}
            ).status_code
            == 421
        )
        assert (
            client.post(
                "/mcp", headers={**valid, "Origin": "https://unexpected.example"}, json={}
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/mcp",
                headers=[("Authorization", f"Bearer {token}"), ("Authorization", "Bearer wrong")],
                json={},
            ).status_code
            == 401
        )
        assert (
            client.post("/mcp", headers=valid, json={"oversized": "a" * 17_000}).status_code == 413
        )
        for path in ("/", "/login", "/policy", "/sync", "/purge", "/mcp/"):
            assert client.request("GET", path, headers=valid).status_code == 404
        assert (
            rpc(
                client,
                token,
                "initialize",
                {
                    "protocolVersion": PROTOCOL,
                    "capabilities": {},
                    "clientInfo": {"name": "synthetic-http-test", "version": "1"},
                },
            )["protocolVersion"]
            == PROTOCOL
        )


def test_sdk_discovery_and_reconnect(tmp_path: Path) -> None:
    token = token_urlsafe(32)
    store = Store(tmp_path / "cache.sqlite3")
    student_id = store.admin_state()["students"][0]["student_id"]
    store.set_policy({student_id: {"schedule"}}, {student_id: {"schedule"}}, 30)
    store.sync_demo()
    app = create_mcp_app(store, token, allowed_hosts=("testserver",))

    async def connect_twice() -> None:
        async with (
            app.router.lifespan_context(app),
            AsyncClient(
                transport=ASGITransport(app=app), headers={"Authorization": f"Bearer {token}"}
            ) as http_client,
        ):
            for attempt in range(2):
                async with Client(
                    streamable_http_client("http://testserver/mcp", http_client=http_client)
                ) as client:
                    assert client.protocol_version == "2026-07-28"
                    if attempt == 0:
                        assert "get_schedule" in {
                            tool.name for tool in (await client.list_tools()).tools
                        }
                    result = await client.call_tool("get_schedule", {"student_id": student_id})
                    assert result.structured_content
                    assert result.structured_content["data"]

    asyncio.run(connect_twice())


def test_tool_contracts_and_immediate_policy_revocation(tmp_path: Path) -> None:
    token = token_urlsafe(32)
    now = datetime(2026, 12, 4, 10, tzinfo=UTC)
    store = Store(tmp_path / "cache.sqlite3", clock=lambda: now)
    visible, hidden = store.admin_state()["students"]
    visible_id = visible["student_id"]
    hidden_id = hidden["student_id"]
    expected = {
        "list_students",
        "get_schedule",
        "get_homework",
        "get_upcoming_tests",
        "get_assignments",
        "get_grades",
        "get_grade_summary",
        "get_study_guides",
        "get_attendance",
        "get_changes",
        "get_connection_status",
    }
    app = create_mcp_app(store, token, allowed_hosts=("testserver",))

    with TestClient(app) as client:
        listed = rpc(client, token, "tools/list")["tools"]
        assert {tool["name"] for tool in listed} == expected
        assert all(tool["annotations"]["readOnlyHint"] for tool in listed)
        schemas = {tool["name"]: tool["outputSchema"] for tool in listed}

        def call(name: str, **arguments: Any) -> dict[str, Any]:
            raw = rpc(client, token, "tools/call", {"name": name, "arguments": arguments})
            assert not raw.get("isError"), raw
            result: dict[str, Any] = raw["structuredContent"]
            Draft202012Validator(schemas[name]).validate(result)
            assert hidden_id not in str(raw)
            assert hidden["label"] not in str(raw)
            return result

        assert call("list_students")["data"] in (None, [])
        assert call("get_schedule", student_id=visible_id)["status"] == "denied"

        collection = {visible_id: set(CATEGORIES), hidden_id: set(CATEGORIES)}
        disclosure = {visible_id: set(CATEGORIES)}
        store.set_policy(collection, disclosure, 30)
        store.sync_demo()

        assert call("list_students")["data"] == [
            {"student_id": visible_id, "label": visible["label"]}
        ]
        assert call("get_connection_status")["meta"]["connection_state"] == "connected"
        assert {
            row["category"] for row in call("get_connection_status", student_id=visible_id)["data"]
        } == set(CATEGORIES)
        for tool in expected - {"list_students", "get_connection_status"}:
            result = call(tool, student_id=visible_id)
            assert result["status"] == "ok", (tool, result)
            if tool != "get_changes":
                assert result["data"], tool

        denied = call("get_schedule", student_id=hidden_id)
        unknown = call("get_schedule", student_id="synthetic-unknown")
        assert denied == unknown
        assert denied["status"] == "denied"
        assert call("get_connection_status", student_id=hidden_id)["data"] is None
        assert (
            call("get_schedule", student_id=visible_id, start="2026-01-01", end="2026-02-02")[
                "status"
            ]
            == "invalid_input"
        )
        page = call("get_schedule", student_id=visible_id, limit=1)
        assert page["meta"]["coverage"]["timezone"] == "Europe/Amsterdam"
        assert page["meta"]["truncated"] is True
        cursor = page["meta"]["next_cursor"]
        assert cursor
        next_page = call("get_schedule", student_id=visible_id, limit=1, cursor=cursor)
        assert next_page["data"] and next_page["data"] != page["data"]
        tampered = ("A" if cursor[0] != "A" else "B") + cursor[1:]
        assert call("get_schedule", student_id=visible_id, limit=1, cursor=tampered)["status"] in {
            "invalid_input",
            "reset_required",
        }
        assert call("get_homework", student_id=visible_id, limit=1, cursor=cursor)["status"] in {
            "invalid_input",
            "reset_required",
        }

        store.set_policy(collection, {}, 30)
        assert (
            call("get_schedule", student_id=visible_id, limit=1, cursor=cursor)["status"]
            == "denied"
        )
        assert call("list_students")["data"] in (None, [])
        assert call("get_connection_status")["status"] == "denied"
