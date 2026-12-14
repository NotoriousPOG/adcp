"""Fail-closed access control for the API and browser app."""

import logging
import os
import secrets
import stat
from ipaddress import ip_address
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from fastapi.security import HTTPBasic

from adcp.audit import Audit, AuditUnavailable, action, request_targets

READ_QUERIES = frozenset({
    "/api/analysis/who-controls", "/api/analysis/blast-radius",
    "/api/analysis/shortest-paths", "/api/analysis/what-if", "/api/remediation/preview",
})
logger = logging.getLogger(__name__)


def install_access(app: FastAPI, database: Path) -> None:
    passwords = {
        role: os.environ.get(f"ADCP_{role.upper()}_PASSWORD", "")
        for role in ("admin", "reader")
    }
    mode = os.environ.get("ADCP_AUTH_MODE", "basic")
    configured = any(passwords.values())
    if mode not in {"basic", "oidc"}:
        raise ValueError("ADCP_AUTH_MODE must be basic or oidc")
    if mode == "basic" and any(k.startswith("ADCP_OIDC_") for k in os.environ):
        raise ValueError("Set ADCP_AUTH_MODE=oidc for enterprise credentials")
    for password in passwords.values():
        if password and (len(password.strip()) < 24 or not password.isascii() or not password.isprintable()):
            raise ValueError("ADCP passwords must contain at least 24 printable ASCII characters")
    if configured and passwords["admin"] == passwords["reader"]:
        raise ValueError("ADCP roles must have distinct passwords")
    public = os.environ.get("ADCP_PUBLIC_ORIGIN", "").rstrip("/")
    if public:
        url = urlsplit(public)
        if (url.scheme != "https" or not url.hostname or url.username is not None or url.path or url.query
                or url.fragment or not public.isascii() or "\\" in public or any(c.isspace() for c in public)):
            raise ValueError("ADCP_PUBLIC_ORIGIN must be an HTTPS origin without a path")
    directory = os.environ.get("ADCP_AUDIT_DIR")
    enterprise = None
    if mode == "oidc":
        if configured or not public or not directory:
            raise ValueError("OIDC requires ADCP_PUBLIC_ORIGIN and ADCP_AUDIT_DIR with Basic passwords unset")
        try:
            from adcp.oidc import Enterprise, landing
        except ImportError as exc:
            raise ValueError("Install the ADCP enterprise extra for OIDC") from exc
        enterprise = Enterprise(public)
        for suffix in ("", "-wal", "-shm", "-journal"):
            try:
                info = Path(str(database) + suffix).lstat()
            except FileNotFoundError:
                continue
            if (os.name != "posix" or not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_mode & 0o077):
                raise ValueError("OIDC requires private, service-owned database files")
    audit = Audit(directory, enterprise.issuer if enterprise else None, database) if directory else None
    basic = HTTPBasic(auto_error=False)

    async def authorize(request: Request, call_next):
        def deny(code: int, reason: str, message: str):
            request.state.reason = reason
            headers = {}
            if code == 401:
                if enterprise:
                    headers["X-ADCP-Login"] = "oidc"
                else:
                    headers["WWW-Authenticate"] = 'Basic realm="ADCP"'
            return JSONResponse({"detail": message}, status_code=code, headers=headers)

        path = request.scope["path"]
        method = request.method
        if not configured and not enterprise:
            return deny(503, "unconfigured", "Configure an ADCP administrator or reader password before serving.")
        origin = f"{request.url.scheme}://{request.url.netloc}"
        if public:
            if origin != public:
                return deny(403, "invalid_origin", "HTTPS origin required")
        else:
            try:
                local = request.client and ip_address(request.client.host).is_loopback
            except ValueError:
                local = False
            if not local or request.url.hostname not in {"127.0.0.1", "::1", "localhost"}:
                return deny(403, "invalid_host", "Local access only")

        # The provider returns via a top-level GET. Never exempt an API or a write.
        returning = enterprise and method == "GET" and path in {"/auth/callback", "/"}
        if not returning:
            origins = request.headers.getlist("origin")
            if ((origins and origins != [origin]) or request.headers.get("sec-fetch-site") in {"cross-site", "same-site"}
                    or (enterprise and method not in {"GET", "HEAD"} and origins != [origin])):
                return deny(403, "cross_origin", "Same-origin access required")

        if enterprise:
            if method == "GET" and path in {"/auth/login", "/auth/callback"}:
                if audit:
                    await audit.record(request)
                if path == "/auth/login":
                    return await enterprise.login(request)
                return await enterprise.callback_response(request)
            identity = enterprise.identify(request)
            if not identity:
                if method == "GET" and path == "/":
                    return landing()
                return deny(401, getattr(request.state, "reason", "login_required"), "Sign in to continue.")
            if method == "POST" and path == "/auth/logout":
                return enterprise.logout(request)
        else:
            try:
                credentials = await basic(request)
            except HTTPException:
                credentials = None
            role = credentials.username if credentials else ""
            expected = passwords.get(role)
            if not credentials or not expected or not secrets.compare_digest(credentials.password, expected):
                return deny(401, "credentials_required", "Authentication required")
            request.state.role = role
            request.state.subject = role

        if request.state.role == "reader" and method not in {"GET", "HEAD"}:
            if method != "POST" or path not in READ_QUERIES:
                return deny(403, "admin_required", "Administrator access required")
        if audit:
            await audit.record(request)
        return await call_next(request)

    @app.middleware("http")
    async def access(request: Request, call_next):
        request.state.mode = mode
        request.state.request_id = secrets.token_hex(16)
        if audit:
            request.state.action = action(request)
        token = request_targets.set({} if audit else None)
        try:
            try:
                response = await authorize(request, call_next)
            except AuditUnavailable:
                raise
            except Exception:
                if audit:
                    await audit.record(request, 500)
                raise
            if audit:
                try:
                    await audit.record(request, response.status_code)
                except AuditUnavailable:
                    # A handler may have committed. Never imply that a retry is safe.
                    logger.critical("ADCP audit result unavailable for request %s", request.state.request_id)
                    response.headers["X-ADCP-Audit"] = "incomplete"
        except AuditUnavailable:
            logger.critical("ADCP audit unavailable for request %s", request.state.request_id)
            response = JSONResponse({"detail": "Service unavailable"}, status_code=503)
        finally:
            request_targets.reset(token)
        response.headers.update({
            "X-Request-ID": request.state.request_id,
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "same-origin" if enterprise and request.scope["path"] == "/" else "no-referrer",
            "Content-Security-Policy": (
                "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; "
                "frame-ancestors 'none'; base-uri 'none'; object-src 'none'; form-action 'self'"
            ),
        })
        return response
