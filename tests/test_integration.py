"""Black-box smoke test through the two runtime listeners."""

from __future__ import annotations

import os
import re
import socket
import stat
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from tempfile import TemporaryDirectory

import httpx
import pytest
from starlette.testclient import TestClient

from magister_mcp.admin import create_admin_app
from magister_mcp.core import Store


@pytest.fixture
def short_socket() -> Iterator[Path]:
    # macOS Unix socket paths cap out at 104 bytes, including pytest's prefix.
    with TemporaryDirectory(prefix="magister-mcp-", dir="/tmp") as directory:
        yield Path(directory) / "mcp.sock"


@pytest.mark.parametrize("configured_password", [None, "fixture-password-é"])
@pytest.mark.parametrize("transport", ["unix", "http"])
def test_fresh_installation_bootstraps_an_empty_install(
    tmp_path: Path, short_socket: Path, configured_password: str | None, transport: str
) -> None:
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    origin = f"http://127.0.0.1:{port}"
    state = tmp_path / "state"
    uds = short_socket
    env = {key: value for key, value in os.environ.items() if not key.startswith("MAGISTER_")}
    env.update(
        MAGISTER_STATE_DIR=str(state),
        MAGISTER_ADMIN_PORT=str(port),
    )
    if transport == "unix":
        env["MAGISTER_MCP_UDS"] = str(uds)
        mcp_origin = "http://localhost"
        mcp_transport = httpx.HTTPTransport(uds=str(uds))
    else:
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            mcp_port = listener.getsockname()[1]
        env["MAGISTER_MCP_PORT"] = str(mcp_port)
        mcp_origin = f"http://127.0.0.1:{mcp_port}"
        mcp_transport = httpx.HTTPTransport()
    if configured_password is not None:
        env["MAGISTER_ADMIN_PASSWORD"] = configured_password
    password = configured_password or "admin"
    command = [sys.executable, "-m", "magister_mcp"]
    mcp_header = None

    with subprocess.Popen(
        command, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT
    ) as app:
        try:
            with (
                httpx.Client(base_url=origin, trust_env=False, timeout=1) as admin,
                httpx.Client(
                    base_url=mcp_origin,
                    transport=mcp_transport,
                    headers={"Accept": "application/json, text/event-stream"},
                    timeout=1,
                ) as mcp,
            ):
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline and app.poll() is None:
                    try:
                        ready = (
                            admin.get("/").status_code == 200
                            and mcp.post("/mcp").status_code == 401
                        )
                    except httpx.TransportError:
                        ready = False
                    if ready:
                        break
                    time.sleep(0.05)
                else:
                    pytest.fail("The administration and MCP listeners did not start")

                mcp_header = (state / "mcp-token").read_text().strip()
                mcp.headers["Authorization"] = mcp_header
                subprocess.run([*command, "init"], env=env, check=True, capture_output=True)
                assert (state / "mcp-token").read_text().strip() == mcp_header
                assert stat.S_IMODE(state.stat().st_mode) == 0o700
                assert stat.S_IMODE((state / "mcp-token").stat().st_mode) == 0o600
                assert not (state / "admin-token").exists()

                def rpc(method: str, params: dict) -> dict:
                    response = mcp.post(
                        "/mcp",
                        json={
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": method,
                            "params": params,
                        },
                    )
                    response.raise_for_status()
                    payload = response.json()
                    assert "error" not in payload, payload
                    return payload["result"]

                def list_students() -> dict:
                    return rpc("tools/call", {"name": "list_students", "arguments": {}})[
                        "structuredContent"
                    ]

                assert mcp.get("/").status_code == 404
                assert mcp.post("/login").status_code == 404
                assert (
                    mcp.post("/mcp", headers={"Authorization": "Bearer invalid"}).status_code == 401
                )
                assert admin.post("/mcp", headers={"Origin": origin}).status_code != 200
                assert admin.get("/", headers={"Host": "invalid.local"}).status_code == 400
                assert admin.post("/login", data={"password": password}).status_code == 403
                assert (
                    admin.post(
                        "/login",
                        headers={"Origin": origin},
                        data={"password": "admin" if configured_password else "wrong"},
                    ).status_code
                    == 401
                )
                assert f'value="{password}"' not in admin.get("/").text

                assert rpc(
                    "initialize",
                    {
                        "protocolVersion": "2025-11-25",
                        "capabilities": {},
                        "clientInfo": {"name": "offline-smoke", "version": "1"},
                    },
                )["serverInfo"]["name"]
                names = {tool["name"] for tool in rpc("tools/list", {})["tools"]}
                assert len(names) == 11
                assert {"list_students", "get_schedule", "get_changes"} <= names
                assert "Demo learner" not in str(list_students())

                sign_in = admin.post(
                    "/login", headers={"Origin": origin}, data={"password": password}
                )
                assert sign_in.status_code == 303
                assert "httponly" in sign_in.headers["set-cookie"].lower()
                dashboard = admin.get("/").text
                csrf = re.findall(r'name="csrf" value="([^"]+)"', dashboard)[0]
                assert "Demo learner" not in dashboard
                assert "Magister account · Unconfigured" in dashboard
                assert 'name="external"' not in dashboard
                assert (
                    admin.post(
                        "/refresh", headers={"Origin": origin}, data={"csrf": "wrong"}
                    ).status_code
                    == 403
                )
                idle = admin.post("/refresh", headers={"Origin": origin}, data={"csrf": csrf})
                assert "Magister refresh is unavailable" in idle.text
                assert list_students()["status"] == "denied"
                assert (
                    admin.post(
                        "/logout", headers={"Origin": origin}, data={"csrf": csrf}
                    ).status_code
                    == 303
                )
                assert (
                    admin.post(
                        "/refresh", headers={"Origin": origin}, data={"csrf": csrf}
                    ).status_code
                    == 401
                )
        finally:
            app.terminate()
            output, _ = app.communicate(timeout=10)
            assert configured_password is None or configured_password.encode() not in output
            assert mcp_header is None or mcp_header.encode() not in output


def test_direct_lan_admin_uses_default_password_and_matching_origin(tmp_path: Path) -> None:
    store = Store(tmp_path / "cache.sqlite3")
    origin = "http://192.168.1.25:8787"

    with TestClient(
        create_admin_app(store, "admin"),
        base_url=origin,
        client=("192.168.1.42", 12345),
    ) as client:
        assert client.get("/").status_code == 200
        assert client.get("/", headers={"Host": "rebind.example:8787"}).status_code == 400
        assert client.get("/", headers={"Host": "192.168.1.25:invalid"}).status_code == 400
        assert (
            client.post(
                "/login",
                data={"password": "admin"},
                headers={"Origin": "http://localhost:8787"},
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/login",
                data={"password": "admin"},
                headers={"Origin": origin},
                follow_redirects=False,
            ).status_code
            == 303
        )

    with TestClient(
        create_admin_app(store, "admin"),
        base_url=origin,
        client=("8.8.8.8", 12345),
    ) as client:
        assert client.get("/", headers={"X-Forwarded-For": "192.168.1.42"}).status_code == 403
