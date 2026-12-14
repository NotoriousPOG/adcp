"""Private JSON Lines audit trail for HTTP operations. Never serialize requests."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import threading
from contextvars import ContextVar
from datetime import datetime, timezone
from pathlib import Path

from fastapi import Request
from starlette.concurrency import run_in_threadpool
from starlette.routing import Match

request_targets: ContextVar[dict[str, list[str]] | None] = ContextVar("audit_targets", default=None)


def target(kind: str, identifier: str) -> None:
    """Record stable references without exposing DNs, filenames or principal names."""
    refs = request_targets.get()
    if refs is not None:
        digest = hashlib.sha256(identifier.encode()).hexdigest()
        values = refs.setdefault(kind, [])
        if digest not in values:
            values.append(digest)


def action(request: Request) -> str:
    path = request.scope["path"]
    if path in {"/auth/login", "/auth/callback", "/auth/logout", "/"}:
        return path
    if path.startswith("/assets/"):
        return "/assets"
    for route in request.app.routes:
        if route.matches(request.scope)[0] == Match.FULL:
            return route.path
    return "unmatched"


class AuditUnavailable(Exception):
    pass


class Audit:
    def __init__(self, directory: str, issuer: str | None, database: Path):
        self.directory = Path(directory)
        self.issuer = issuer
        self.lock = threading.Lock()
        if not self.directory.is_absolute() or os.name != "posix":
            raise ValueError("ADCP_AUDIT_DIR must be an absolute private directory on POSIX")
        self.path = self.directory / "events.jsonl"
        web = Path(__file__).resolve().parents[2] / "web" / "dist"
        if self.path.resolve() == database.resolve() or self.directory.resolve().is_relative_to(web.resolve()):
            raise ValueError("Keep ADCP_AUDIT_DIR separate from the database and web assets")
        self.append(None)  # refuse to start if the destination is unsafe or unavailable

    def append(self, record: dict | None):
        with self.lock:
            folder = os.open(self.directory, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
            try:
                info = os.fstat(folder)
                if info.st_uid != os.geteuid() or info.st_mode & 0o077:
                    raise PermissionError("ADCP_AUDIT_DIR must be private and owned by the service")
                flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
                fd = os.open(self.path.name, flags, 0o600, dir_fd=folder)
                try:
                    info = os.fstat(fd)
                    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                            or info.st_nlink != 1 or info.st_mode & 0o077):
                        raise PermissionError("Unsafe audit file")
                    if record is not None:
                        record["time"] = datetime.now(timezone.utc).isoformat()
                        data = (json.dumps(record, separators=(",", ":")) + "\n").encode()
                        if os.write(fd, data) != len(data):
                            raise OSError("Incomplete audit record")
                        os.fsync(fd)
                finally:
                    os.close(fd)
            finally:
                os.close(folder)

    async def record(self, request: Request, status: int | None = None):
        state = request.state
        event = {
            "request_id": state.request_id, "action": state.action,
            "method": request.method if request.method in {"GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH"} else "OTHER",
            "mode": "oidc" if self.issuer else "basic", "issuer": self.issuer,
            "subject": getattr(state, "subject", None), "role": getattr(state, "role", None),
            "status": status, "reason": getattr(state, "reason", None),
            "outcome": ("started" if status is None else "error" if status >= 500 else
                        "denied" if status in (401, 403) else "failed" if status >= 400 else "success"),
            "target_sha256": request_targets.get() or {},
        }
        try:
            await run_in_threadpool(self.append, event)
        except OSError as exc:
            raise AuditUnavailable from exc
