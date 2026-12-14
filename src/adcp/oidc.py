"""Single-issuer confidential web client. Only opaque handles reach the browser."""

from __future__ import annotations

import base64
import hashlib
import os
import secrets
import ssl
import time
from dataclasses import dataclass
from urllib.parse import urlencode, urlsplit

import httpx
import jwt
from fastapi import Request
from fastapi.responses import HTMLResponse, RedirectResponse

SESSION = "__Host-adcp"
FLOW = "__Host-adcp-flow"
COOKIE = dict(secure=True, httponly=True, samesite="lax", path="/")
FLOW_SECONDS = 300
IDLE_SECONDS = 600
SESSION_SECONDS = 1800
MAX_ENTRIES = 2048


@dataclass(frozen=True)
class Pending:
    state: str
    nonce: str
    verifier: str
    expires: float


@dataclass
class Identity:
    subject: str
    role: str
    expires: float
    idle: float


def _https(value: str) -> str:
    url = urlsplit(value)
    if (url.scheme != "https" or not url.hostname or url.username is not None or url.query
            or url.fragment or not value.isascii() or "\\" in value or any(c.isspace() for c in value)):
        raise ValueError("Expected a trusted HTTPS endpoint")
    return value


def _random() -> str:
    return secrets.token_urlsafe(32)


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def _strings(value: object) -> list[str]:
    return value if isinstance(value, list) and all(isinstance(v, str) for v in value) else []


def landing() -> HTMLResponse:
    return HTMLResponse("""<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sign in | AD Control Paths</title>
<style>body{background:#09090b;color:#f4f4f5;font:16px system-ui;margin:15vh auto;
max-width:26rem;padding:1.5rem}p{color:#b3b5bf;line-height:1.6}a{display:inline-block;
background:#e4e4e7;color:#09090b;padding:.75rem 1rem;text-decoration:none;border-radius:5px}</style>
<main><h1>AD Control Paths</h1><p>Sign in with your organization account and complete
multi-factor authentication to continue.</p><a href="/auth/login">Sign in with SSO</a></main></html>""")


def reject(request: Request, reason: str, status: int = 403):
    request.state.reason = reason
    message = "Sign-in service unavailable." if status == 503 else "Sign-in failed or access was denied."
    return HTMLResponse(f'<!doctype html><title>Sign in</title><p>{message}</p><a href="/">Return to sign in</a>',
                        status_code=status)


class Enterprise:
    """Owned by one ASGI event loop. No token or session survives a restart."""

    def __init__(self, origin: str):
        try:
            self.issuer = _https(os.environ.get("ADCP_OIDC_ISSUER", ""))
        except ValueError as exc:
            raise ValueError("ADCP_OIDC_ISSUER must be an HTTPS issuer URL") from exc
        self.client_id = os.environ.get("ADCP_OIDC_CLIENT_ID", "").strip()
        self.secret = os.environ.get("ADCP_OIDC_CLIENT_SECRET", "")
        self.acr = os.environ.get("ADCP_OIDC_MFA_ACR", "").strip()
        if self.acr and any(c.isspace() for c in self.acr):
            raise ValueError("ADCP_OIDC_MFA_ACR must name one authentication context")
        if not origin or not self.client_id or not self.secret.strip():
            raise ValueError("OIDC requires ADCP_PUBLIC_ORIGIN, ADCP_OIDC_CLIENT_ID and ADCP_OIDC_CLIENT_SECRET")
        ca_file = os.environ.get("ADCP_OIDC_CA_FILE")
        self.trust = ssl.create_default_context(cafile=ca_file)
        self.callback = origin + "/auth/callback"
        self.pending: dict[str, Pending] = {}
        self.sessions: dict[str, Identity] = {}

    def _prune(self):
        now = time.time()
        self.pending = {k: v for k, v in self.pending.items() if now < v.expires}
        self.sessions = {k: v for k, v in self.sessions.items() if now < min(v.expires, v.idle)}

    def identify(self, request: Request) -> Identity | None:
        key = _digest(request.cookies.get(SESSION, ""))
        identity = self.sessions.get(key)
        if identity:
            now = time.time()
            if now >= min(identity.idle, identity.expires):
                del self.sessions[key]
                request.state.reason = "session_expired"
                return None
            identity.idle = now + IDLE_SECONDS
            request.state.subject = identity.subject
            request.state.role = identity.role
        return identity

    def logout(self, request: Request):
        self.sessions.pop(_digest(request.cookies.get(SESSION, "")), None)
        self.pending.pop(_digest(request.cookies.get(FLOW, "")), None)
        response = RedirectResponse("/", status_code=303)
        for cookie in (SESSION, FLOW):
            response.delete_cookie(cookie, **COOKIE)
        response.headers["Clear-Site-Data"] = '"cache", "storage"'
        return response

    async def _metadata(self, client: httpx.AsyncClient) -> dict:
        url = self.issuer.rstrip("/") + "/.well-known/openid-configuration"
        data = (await client.get(url)).raise_for_status().json()
        if data["issuer"] != self.issuer:
            raise ValueError("Incorrect provider")
        for field in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
            _https(data[field])
        if "client_secret_post" not in _strings(data.get("token_endpoint_auth_methods_supported")):
            raise ValueError("Provider must support client_secret_post")
        return data

    async def login(self, request: Request):
        try:
            async with httpx.AsyncClient(verify=self.trust, trust_env=False, timeout=8) as client:
                metadata = await self._metadata(client)
        except (httpx.HTTPError, ValueError, KeyError, TypeError, AttributeError):
            return reject(request, "provider_unavailable", 503)
        self._prune()
        self.pending.pop(_digest(request.cookies.get(FLOW, "")), None)
        if len(self.pending) >= MAX_ENTRIES:
            return reject(request, "login_capacity", 503)
        handle = _random()
        flow = Pending(_random(), _random(), _random(), time.time() + FLOW_SECONDS)
        self.pending[_digest(handle)] = flow
        challenge = hashlib.sha256(flow.verifier.encode()).digest()
        params = {
            "response_type": "code", "scope": "openid", "client_id": self.client_id,
            "redirect_uri": self.callback, "nonce": flow.nonce, "state": flow.state,
            "code_challenge_method": "S256",
            "code_challenge": base64.urlsafe_b64encode(challenge).rstrip(b"=").decode(),
        }
        if self.acr:
            params["acr_values"] = self.acr
        response = RedirectResponse(metadata["authorization_endpoint"] + "?" + urlencode(params), status_code=303)
        response.set_cookie(FLOW, handle, max_age=FLOW_SECONDS, **COOKIE)
        return response

    def _verify(self, token: str, keys: list, flow: Pending) -> dict:
        header = jwt.get_unverified_header(token)
        kid = header.get("kid")
        if not isinstance(kid, str) or not kid or header.get("alg") != "RS256":
            raise ValueError("Unsupported signing key")
        key, = [k for k in keys if k.get("kid") == kid and k.get("kty") == "RSA"
                and k.get("use", "sig") == "sig" and k.get("alg", "RS256") == "RS256"]
        public = jwt.PyJWK.from_dict(key, algorithm="RS256").key
        if public.key_size < 2048:
            raise ValueError("Invalid key size")
        claims = jwt.decode(token, public, algorithms=["RS256"], issuer=self.issuer, audience=self.client_id,
                            options={"strict_aud": True, "require": ["iss", "aud", "sub", "exp", "iat", "nonce"]})
        if (claims["nonce"] != flow.nonce or claims.get("azp", self.client_id) != self.client_id
                or not claims["sub"].strip() or not claims["sub"].isprintable() or len(claims["sub"]) > 255
                or type(claims["exp"]) is not int or type(claims["iat"]) is not int):
            raise ValueError("Invalid ID token claims")
        return claims

    async def callback_response(self, request: Request):
        params = request.query_params
        key = _digest(request.cookies.get(FLOW, ""))
        flow = self.pending.get(key)
        if (not flow or time.time() >= flow.expires or params.getlist("state") != [flow.state]
                or params.getlist("iss") not in ([], [self.issuer])):
            return reject(request, "invalid_login_state")
        del self.pending[key]  # consume before the first await, including on provider errors
        if "error" in params or len(params.getlist("code")) != 1 or not params["code"]:
            return reject(request, "code_missing")
        try:
            async with httpx.AsyncClient(verify=self.trust, trust_env=False, timeout=8) as client:
                metadata = await self._metadata(client)
                result = await client.post(metadata["token_endpoint"], data={
                    "grant_type": "authorization_code", "client_id": self.client_id, "client_secret": self.secret,
                    "redirect_uri": self.callback, "code": params["code"], "code_verifier": flow.verifier,
                })
                token = result.raise_for_status().json()["id_token"]
                keys = (await client.get(metadata["jwks_uri"])).raise_for_status().json()["keys"]
                claims = self._verify(token, keys, flow)
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code == 400:
                return reject(request, "code_rejected")
            return reject(request, "provider_unavailable", 503)
        except httpx.HTTPError:
            return reject(request, "provider_unavailable", 503)
        except (jwt.PyJWTError, ValueError, KeyError, TypeError, AttributeError, OverflowError):
            return reject(request, "invalid_id_token")
        request.state.subject = claims["sub"]
        mfa = claims.get("acr") == self.acr if self.acr else "mfa" in _strings(claims.get("amr"))
        if not mfa:
            return reject(request, "mfa_required")
        assigned = set(_strings(claims.get("roles"))) & {"ADCP.Admin", "ADCP.Reader"}
        if len(assigned) != 1:
            return reject(request, "role_required")
        role = "admin" if "ADCP.Admin" in assigned else "reader"
        self._prune()
        self.sessions.pop(_digest(request.cookies.get(SESSION, "")), None)
        if len(self.sessions) >= MAX_ENTRIES:
            return reject(request, "session_capacity", 503)
        now = time.time()
        expires = min(now + SESSION_SECONDS, claims["exp"])
        handle = _random()
        self.sessions[_digest(handle)] = Identity(claims["sub"], role, expires, now + IDLE_SECONDS)
        request.state.role = role
        response = RedirectResponse("/", status_code=303)
        response.delete_cookie(FLOW, **COOKIE)
        response.set_cookie(SESSION, handle, max_age=int(expires - now), **COOKIE)
        return response
