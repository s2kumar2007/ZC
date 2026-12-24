"""OAuth sign-in, so an AI app can connect with only the URL: no token or header to paste.

The MCP library speaks the protocol (discovery, client registration, PKCE, the token endpoint). This module decides
who may connect. An approver signs in on the consent page and picks the one agent the app will act as, so the app
gets exactly that agent's policy. What it receives can call tools as that agent; it can never approve a call.

Any app may register itself, as the MCP specification expects: registering grants nothing. Codes and tokens are random and
stored only as digests. A connection ends when it is disconnected, after 90 days, or when its agent or the approver
who allowed it is revoked.
"""

from __future__ import annotations

import html
import secrets
import time
from dataclasses import dataclass, field
from urllib.parse import parse_qs, urlsplit

from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    AuthorizeError,
    RefreshToken,
    RegistrationError,
    TokenError,
    construct_redirect_uri,
)
from mcp.server.auth.settings import AuthSettings, ClientRegistrationOptions, RevocationOptions
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from starlette.requests import Request
from starlette.responses import HTMLResponse, PlainTextResponse, RedirectResponse
from starlette.routing import Route

from . import access, identity
from .store import StateStore

ACCESS_SECONDS = 3600
GRANT_SECONDS = 90 * 24 * 3600
CODE_SECONDS = 120
CONSENT_SECONDS = 600
OVERLAP_SECONDS = 60  # a replaced token still settles requests already on their way
MAX_CLIENTS = 1000
MAX_PENDING = 500
LOOPBACK = ("localhost", "127.0.0.1", "::1")
UNSAFE_SCHEMES = ("javascript", "data", "vbscript", "file", "blob", "about", "")
PAGE_HEADERS = {"X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer", "Cache-Control": "no-store",
                "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'"}


def check_public_url(url: str) -> None:
    parts = urlsplit(url)
    if parts.scheme != "https" and not (parts.scheme == "http" and parts.hostname in LOOPBACK):
        raise RuntimeError(f"DWARPAL_PUBLIC_URL must start with https:// (plain http only for localhost), not {url}")
    if parts.path or parts.query or parts.fragment:
        raise RuntimeError(f"DWARPAL_PUBLIC_URL must be only a scheme and host, not {url}")


@dataclass
class Pending:
    """A connection request on the consent page. `step` changes when the approver signs in and must be posted back."""
    client: OAuthClientInformationFull
    params: AuthorizationParams
    created: float = field(default_factory=time.time)
    approver: str = ""
    step: str = ""


class Provider:
    """The library's authorization server interface, over Dwarpal's agents and approvers."""

    def __init__(self, broker, store: StateStore, approvers_file: str, public_url: str) -> None:
        self.broker = broker
        self.store = store
        self.approvers_file = approvers_file
        self.public_url = public_url
        self.resource = f"{public_url}/mcp"
        self.pending: dict[str, Pending] = {}
        self.codes: dict[str, tuple[AuthorizationCode, str, str]] = {}  # digest -> (code, agent, approver)
        self._refusal_logged = 0.0

    def settings(self) -> AuthSettings:
        return AuthSettings(
            issuer_url=self.public_url, resource_server_url=self.resource, validate_token_resource=True,
            client_registration_options=ClientRegistrationOptions(enabled=True),
            revocation_options=RevocationOptions(enabled=True),
        )

    # ---- apps
    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        data = self.store.load_client(client_id)
        return OAuthClientInformationFull.model_validate_json(data) if data else None

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        for uri in client_info.redirect_uris or []:
            parts = urlsplit(str(uri))
            if parts.scheme in UNSAFE_SCHEMES or (parts.scheme == "http" and parts.hostname not in LOOPBACK):
                raise RegistrationError("invalid_redirect_uri", "redirect URIs must use https, or http on localhost")
        now = time.time()
        if not self.store.room_for_client(MAX_CLIENTS, now - CONSENT_SECONDS):
            raise RegistrationError("invalid_client_metadata", "too many registrations, try again later")
        self.store.save_client(client_info.client_id, now, client_info.model_dump_json())

    # ---- consent
    async def authorize(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
        if params.resource and params.resource.rstrip("/") != self.resource:
            raise AuthorizeError("invalid_target", f"this server is {self.resource}")
        now = time.time()
        self.pending = {k: p for k, p in self.pending.items() if now - p.created < CONSENT_SECONDS}
        if len(self.pending) >= MAX_PENDING:
            raise AuthorizeError("temporarily_unavailable", "too many sign-ins are open, try again later")
        key = secrets.token_urlsafe(32)
        self.pending[key] = Pending(client, params)
        return f"{self.public_url}/oauth/connect?request={key}"

    async def consent(self, request: Request):
        """GET: sign in. POST with a token: choose an agent. POST with that page's step: allow or deny."""
        key = request.query_params.get("request", "")
        item = self.pending.get(key)
        if item is None or time.time() - item.created > CONSENT_SECONDS:
            return _page("<h1>This request has expired</h1><p>Go back to the app and connect again.</p>", 400)
        if request.method == "GET":
            item.approver = item.step = ""  # a reload always starts again at the sign-in
            return _page(self._sign_in(item))
        body = b""
        async for chunk in request.stream():
            body += chunk
            if len(body) > 4096:
                return PlainTextResponse("too large", status_code=413)
        form = {k: v[0] for k, v in parse_qs(body.decode("utf-8", "replace")).items()}
        if "token" in form:
            try:
                name = access.who(self.approvers_file, form["token"].strip())
            except access.AccessError:
                name = None
            if name is None:
                return _page(self._sign_in(item, "That approver token is not valid. It may have expired."), 401)
            item.approver, item.step = name, secrets.token_urlsafe(32)
            return _page(self._choose(item))
        if not item.step or not secrets.compare_digest(form.get("step", "").encode(), item.step.encode()):
            return _page(self._sign_in(item, "Please sign in again."), 401)
        state, back = item.params.state, str(item.params.redirect_uri)
        if form.get("decision") != "allow":
            del self.pending[key]
            return _redirect(construct_redirect_uri(back, error="access_denied", state=state, iss=self.public_url))
        agent = form.get("agent", "")
        if agent not in self.broker.catalog.agents():
            return _page(self._choose(item, "Choose an agent."), 400)
        del self.pending[key]
        code = secrets.token_urlsafe(32)
        now = time.time()
        self.codes = {k: c for k, c in self.codes.items() if c[0].expires_at > now}
        self.codes[access.digest(code)] = (AuthorizationCode(
            code=code, scopes=[], expires_at=now + CODE_SECONDS, client_id=item.client.client_id,
            code_challenge=item.params.code_challenge, redirect_uri=item.params.redirect_uri,
            redirect_uri_provided_explicitly=item.params.redirect_uri_provided_explicitly,
            resource=self.resource, subject=agent), agent, item.approver)
        return _redirect(construct_redirect_uri(back, code=code, state=state, iss=self.public_url))

    def _about(self, item: Pending) -> str:
        parts = urlsplit(str(item.params.redirect_uri))
        where = ("an app on this computer" if parts.hostname in LOOPBACK
                 else parts.hostname if parts.scheme == "https" else f"an app that opens {parts.scheme}: links")
        return (f"<h1>Connect {html.escape(app_name(item.client))}?</h1>"
                f"<p>Access goes to <b>{html.escape(where or 'an unknown address')}</b>. The app chose its own name, "
                "so check this address. Continue only if you started this yourself.</p>")

    def _sign_in(self, item: Pending, error: str = "") -> str:
        return self._about(item) + _error(error) + (
            '<form method="post"><label for="t">Your approver token</label>'
            '<input id="t" name="token" type="password" autocomplete="current-password" required autofocus>'
            "<button>Continue</button></form>")

    def _choose(self, item: Pending, error: str = "") -> str:
        options = "".join(f"<option>{html.escape(str(a))}</option>" for a in self.broker.catalog.agents())
        return self._about(item) + _error(error) + (
            f'<form method="post"><input type="hidden" name="step" value="{item.step}">'
            f'<label for="a">It will act as this agent</label><select id="a" name="agent" required>{options}</select>'
            "<p class=\"hint\">It gets this agent's permissions and can never approve calls. "
            "You can disconnect it from the dashboard.</p>"
            '<button name="decision" value="allow">Allow</button>'
            '<button class="no" name="decision" value="deny">Deny</button></form>')

    # ---- codes and tokens
    async def load_authorization_code(self, client, authorization_code: str) -> AuthorizationCode | None:
        found = self.codes.get(access.digest(authorization_code))
        return found[0] if found and found[0].client_id == client.client_id else None

    async def exchange_authorization_code(self, client, authorization_code: AuthorizationCode) -> OAuthToken:
        found = self.codes.pop(access.digest(authorization_code.code), None)
        if found is None:
            raise TokenError("invalid_grant", "the code was already used")
        _, agent, approver = found
        now = time.time()
        grant = {
            "id": secrets.token_hex(6), "client_id": client.client_id, "app": app_name(client),
            "host": urlsplit(str(authorization_code.redirect_uri)).hostname or "", "agent": agent,
            "approver": approver, "created": now, "expires": now + GRANT_SECONDS,
        }
        if not self._alive(grant):
            raise TokenError("invalid_grant", "the agent or approver was revoked")
        tokens = self._issue(grant)
        self._event(grant, f"{approver} connected {grant['app']} ({grant['host']}) as {agent}")
        return tokens

    def _issue(self, grant: dict) -> OAuthToken:
        """New access and refresh tokens for a connection; the ones they replace stop working."""
        now = time.time()
        new_access, new_refresh = "dwa_" + secrets.token_urlsafe(32), "dwr_" + secrets.token_urlsafe(32)
        grant["old_access"], grant["old_access_until"] = grant.get("access"), min(
            now + OVERLAP_SECONDS, grant.get("access_expires", now))
        grant["old_refresh"], grant["rotated"] = grant.get("refresh"), now
        grant["access"], grant["refresh"] = access.digest(new_access), access.digest(new_refresh)
        grant["access_expires"] = min(now + ACCESS_SECONDS, grant["expires"])
        self.store.save_grant(grant)
        return OAuthToken(access_token=new_access, refresh_token=new_refresh,
                          expires_in=max(1, int(grant["access_expires"] - now)))

    async def load_refresh_token(self, client, refresh_token: str) -> RefreshToken | None:
        digest = access.digest(refresh_token)
        for grant in self.store.grants():
            if grant["client_id"] != client.client_id:
                continue
            if grant["refresh"] == digest and self._alive(grant):
                return RefreshToken(token=refresh_token, client_id=client.client_id, scopes=[],
                                    expires_at=int(grant["expires"]), resource=self.resource, subject=grant["agent"])
            if grant.get("old_refresh") == digest and time.time() - grant["rotated"] > OVERLAP_SECONDS:
                self.disconnect(grant["id"], "a refresh token was used twice")  # one of the two users stole it
        return None

    async def exchange_refresh_token(self, client, refresh_token: RefreshToken, scopes: list[str]) -> OAuthToken:
        digest = access.digest(refresh_token.token)
        for grant in self.store.grants():
            if grant["refresh"] == digest and grant["client_id"] == client.client_id:
                return self._issue(grant)
        raise TokenError("invalid_grant", "the refresh token was already used")

    def _alive(self, grant: dict) -> bool:
        try:
            approvers = access.load(self.approvers_file)
        except access.AccessError:
            return False
        return (time.time() < grant["expires"] and grant["agent"] in self.broker.catalog.agents()
                and grant["approver"] in approvers)

    async def load_access_token(self, token: str) -> AccessToken | None:
        """Every /mcp request passes here, with an OAuth token or an agent's own fixed token."""
        if token.startswith("dwa_"):
            digest, now = access.digest(token), time.time()
            for grant in self.store.grants():
                current = grant["access"] == digest and now < grant["access_expires"]
                previous = grant.get("old_access") == digest and now < grant["old_access_until"]
                if (current or previous) and self._alive(grant):
                    return AccessToken(token=token, client_id=grant["client_id"], scopes=[], resource=self.resource,
                                       subject=grant["agent"], claims={"connection": grant["id"], "app": grant["app"]})
            return None  # usually just expired: the app refreshes it
        agent, why = identity.owner(self.broker.catalog, token)
        if agent is None:
            if time.time() - self._refusal_logged > 60:  # a flood of bad tokens must not fill the audit log
                self._refusal_logged = time.time()
                self.broker.record_event({"kind": "auth", "run_id": "", "agent": "unverified", "tool": "(sign-in)",
                                          "decision": "BLOCK", "reason": f"{why}; further refusals in the next "
                                          "minute are not recorded"})
            return None
        return AccessToken(token=token, client_id=f"agent:{agent}", scopes=[], resource=self.resource, subject=agent)

    async def verify_token(self, token: str) -> AccessToken | None:
        return await self.load_access_token(token)

    async def revoke_token(self, token: AccessToken | RefreshToken) -> None:
        digest = access.digest(token.token)
        for grant in self.store.grants():
            if digest in (grant["access"], grant["refresh"]):
                self.disconnect(grant["id"], "the app disconnected")

    # ---- connections
    def connections(self) -> list[dict]:
        keys = ("id", "app", "host", "agent", "approver", "created", "expires")
        return [{k: g[k] for k in keys} for g in self.store.grants() if self._alive(g)]

    def disconnect(self, grant_id: str, why: str) -> bool:
        grant = next((g for g in self.store.grants() if g["id"] == grant_id), None)
        if grant is None:
            return False
        self.store.delete_grant(grant_id)
        self._event(grant, f"{grant['app']} was disconnected from {grant['agent']}: {why}")
        return True

    def _event(self, grant: dict, reason: str) -> None:
        self.broker.record_event({"kind": "connection", "run_id": "", "agent": grant["agent"], "tool": "(connection)",
                                  "decision": "MONITOR", "reason": reason, "connection": grant["id"]})

    def routes(self) -> list[Route]:
        return [Route("/oauth/connect", self.consent, methods=["GET", "POST"])]


def app_name(client: OAuthClientInformationFull) -> str:
    name = "".join(c for c in client.client_name or "" if c.isprintable()).strip()
    return name[:60] or "Unnamed app"


def _redirect(url: str) -> RedirectResponse:
    return RedirectResponse(url, 303, {"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"})


def _error(text: str) -> str:
    return f'<p class="err" role="alert">{html.escape(text)}</p>' if text else ""


def _page(content: str, status: int = 200) -> HTMLResponse:
    from .dashboard import LOGIN

    style = LOGIN[LOGIN.index("<style>") + 7:LOGIN.index("</style>")]
    return HTMLResponse(f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Connect an app · Dwarpal</title>
<meta name="viewport" content="width=device-width, initial-scale=1"><style>{style}
form{{padding:0;border:0;background:none;max-width:none}}main{{width:100%;max-width:420px;background:var(--card);
border:1px solid var(--line);border-radius:14px;padding:28px}}h1{{overflow-wrap:anywhere;margin-bottom:8px}}b{{color:var(--text);
overflow-wrap:anywhere}}select{{width:100%;font:inherit;padding:11px 12px;border-radius:10px;border:1px solid var(--line);
background:var(--bg);color:inherit}}.hint{{font-size:13.5px;margin:10px 0 4px}}.no{{background:none;color:inherit;border:1px solid var(--line)}}
select:focus-visible{{outline:2px solid var(--brand);outline-offset:2px}}</style></head><body><main>{content}</main></body></html>""",
                        status, PAGE_HEADERS)
