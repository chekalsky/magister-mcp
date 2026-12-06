"""Start the administration and MCP listeners in one process."""

from __future__ import annotations

import argparse
import asyncio
import fcntl
import os
import re
import secrets
import signal
import stat
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass, field
from pathlib import Path
from tempfile import NamedTemporaryFile

import uvicorn

from .admin import DEFAULT_ADMIN_PASSWORD, create_admin_app
from .core import Store
from .magister_auto import maintain
from .mcp_app import create_mcp_app

TOKEN = re.compile(r"[A-Za-z0-9_-]{32,128}")


@dataclass(frozen=True)
class Settings:
    state: Path
    admin_password: str = field(repr=False)
    mcp_secret: Path
    admin_host: str
    admin_port: int
    admin_origin: str | None
    mcp_host: str
    mcp_port: int
    mcp_uds: Path | None
    mcp_allowed_hosts: tuple[str, ...]

    @classmethod
    def from_env(cls) -> Settings:
        state = Path(os.environ.get("MAGISTER_STATE_DIR", ".state"))
        admin_port = int(os.environ.get("MAGISTER_ADMIN_PORT", "8787"))
        admin_host = os.environ.get("MAGISTER_ADMIN_HOST", "127.0.0.1")
        mcp_port = int(os.environ.get("MAGISTER_MCP_PORT", "8000"))
        uds = os.environ.get("MAGISTER_MCP_UDS")
        default_hosts = "localhost" if uds else f"127.0.0.1:{mcp_port},localhost:{mcp_port}"
        return cls(
            state=state,
            admin_password=os.environ.get("MAGISTER_ADMIN_PASSWORD", DEFAULT_ADMIN_PASSWORD),
            mcp_secret=Path(os.environ.get("MAGISTER_MCP_SECRET_FILE", state / "mcp-token")),
            admin_host=admin_host,
            admin_port=admin_port,
            admin_origin=os.environ.get("MAGISTER_ADMIN_ORIGIN") or None,
            mcp_host=os.environ.get("MAGISTER_MCP_HOST", "127.0.0.1"),
            mcp_port=mcp_port,
            mcp_uds=Path(uds) if uds else None,
            mcp_allowed_hosts=tuple(
                host.strip()
                for host in os.environ.get("MAGISTER_MCP_ALLOWED_HOSTS", default_hosts).split(",")
                if host.strip()
            ),
        )


def _private_directory(path: Path) -> None:
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    metadata = path.stat()
    if metadata.st_uid != os.getuid() or stat.S_IMODE(metadata.st_mode) != 0o700:
        raise ValueError(
            "The state directory must be owned by the application user and have mode 0700"
        )


def _secret(path: Path, prefix: str = "") -> str:
    with os.fdopen(
        os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "r", encoding="ascii"
    ) as file:
        metadata = os.fstat(file.fileno())
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_uid != os.getuid()
            or stat.S_IMODE(metadata.st_mode) != 0o600
        ):
            raise ValueError(
                "Application secret files must be owned by the application user and have mode 0600"
            )
        value = file.read(160).removesuffix("\n")
    raw = value.removeprefix(prefix)
    if not value.startswith(prefix) or not TOKEN.fullmatch(raw):
        raise ValueError("An application secret file has an invalid format")
    return raw


def _initialize_secret(path: Path, prefix: str = "") -> None:
    if not path.exists():
        with NamedTemporaryFile(mode="w", dir=path.parent, encoding="ascii") as temporary:
            temporary.write(prefix + secrets.token_urlsafe(32) + "\n")
            temporary.flush()
            os.fsync(temporary.fileno())
            with suppress(FileExistsError):
                os.link(temporary.name, path)
    _secret(path, prefix)


def initialize(settings: Settings) -> None:
    _private_directory(settings.state)
    _initialize_secret(settings.mcp_secret, "Bearer ")


class Listener(uvicorn.Server):
    @contextmanager
    def capture_signals(self) -> Iterator[None]:
        # Both listeners share the main loop, which owns process signals.
        yield


async def serve(settings: Settings, store: Store, mcp_token: str) -> None:
    if settings.mcp_uds is not None and settings.mcp_uds.exists():
        if not settings.mcp_uds.is_socket():
            raise ValueError("The MCP socket path is occupied by a non-socket file")
        settings.mcp_uds.unlink()
    loop = asyncio.get_running_loop()
    refresh = asyncio.Event()
    worker = None

    def request_refresh() -> bool:
        if worker is None or worker.done():
            return False
        loop.call_soon_threadsafe(refresh.set)
        return True

    admin = Listener(
        uvicorn.Config(
            create_admin_app(
                store,
                settings.admin_password,
                origin=settings.admin_origin,
                refresh=request_refresh,
            ),
            host=settings.admin_host,
            port=settings.admin_port,
            access_log=False,
            proxy_headers=False,
            timeout_graceful_shutdown=5,
            ws="none",
        )
    )
    mcp = Listener(
        uvicorn.Config(
            create_mcp_app(store, mcp_token, allowed_hosts=settings.mcp_allowed_hosts),
            host=settings.mcp_host,
            port=settings.mcp_port,
            uds=str(settings.mcp_uds) if settings.mcp_uds else None,
            access_log=False,
            proxy_headers=False,
            timeout_graceful_shutdown=5,
            ws="none",
        )
    )
    stopped = asyncio.Event()
    for signum in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(signum, stopped.set)
    server_tasks = [asyncio.create_task(listener.serve()) for listener in (admin, mcp)]
    stop_task = asyncio.create_task(stopped.wait())
    if os.environ.get("MAGISTER_SCHOOL"):
        worker = asyncio.create_task(maintain(store, refresh))
    background = [worker] if worker is not None else []
    try:
        await asyncio.wait([*server_tasks, stop_task], return_when=asyncio.FIRST_COMPLETED)
    finally:
        admin.should_exit = mcp.should_exit = True
        for task in [*background, stop_task]:
            task.cancel()
        await asyncio.gather(*background, stop_task, return_exceptions=True)
        await asyncio.gather(*server_tasks)
        for signum in (signal.SIGINT, signal.SIGTERM):
            loop.remove_signal_handler(signum)
    if not stopped.is_set():
        raise RuntimeError("An application listener exited")


def main() -> None:
    parser = argparse.ArgumentParser(description="Magister MCP local installation")
    parser.add_argument("command", nargs="?", choices=("init", "serve"), default="serve")
    command = parser.parse_args().command
    os.umask(0o077)
    try:
        settings = Settings.from_env()
        initialize(settings)
        if command == "init":
            print("The MCP credential is ready in its configured secret file.")
            return
        mcp_token = _secret(settings.mcp_secret, "Bearer ")
        if secrets.compare_digest(settings.admin_password.encode(), mcp_token.encode()):
            raise ValueError("Administration and MCP require distinct secrets")
        with (settings.state / "app.lock").open("a") as process_lock:
            fcntl.flock(process_lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            store = Store(settings.state / "cache.sqlite3")
            store.set_source_state("unconfigured")
            asyncio.run(serve(settings, store, mcp_token))
    except FileNotFoundError:
        parser.exit(1, "Application paths are missing. Check the state and socket volume mounts.\n")
    except BlockingIOError:
        parser.exit(1, "Another application process already owns this state directory.\n")
    except (OSError, ValueError, RuntimeError) as error:
        # Keep diagnostics independent of file contents, HTTP inputs and tracebacks.
        parser.exit(
            1,
            f"Application setup failed ({type(error).__name__}). Check permissions and configuration.\n",
        )


if __name__ == "__main__":
    main()
