"""OAuth 2.0 web flow for the read-only Gmail connection (plan section 4.1).

Streamlit starts a brand-new session when Google redirects back with the auth
``code``, so ``state`` and the PKCE ``code_verifier`` live in a server-side,
TTL'd, single-use registry (the resource held by ``st.cache_resource``). The
tokens themselves are never persisted: they stay in ``st.session_state`` as a
credentials object and are discarded on disconnect (revoked at Google) or on
expiry (no refresh token, ``access_type="online"``).
"""

from __future__ import annotations

import os
import secrets
import time
from dataclasses import dataclass
from typing import Any

import streamlit as st
from google.oauth2.credentials import Credentials
from google_auth_oauthlib.flow import Flow
from googleapiclient.discovery import build as build_discovery

from gmail_inbox import config
from gmail_inbox.errors import (
    AuthError,
    AuthExpired,
    ScopeDenied,
    TokenRevocationFailed,
)

STATE_STORE_KEY = "gmail_auth_states"
STATE_TTL_SECONDS = 600
SCOPE = config.SCOPE
REVOKE_URL = "https://oauth2.googleapis.com/revoke"

GRANTED_SCOPE_MARKER = "gmail.readonly"


class GmailAuthServiceUnavailable(AuthError):
    pass


@dataclass(frozen=True)
class PendingLogin:
    state: str
    code_verifier: str
    created_at: float


@dataclass
class ConnectedAccount:
    email: str


def _client_config() -> dict:
    client_id = config.CLIENT_ID
    client_secret = config.CLIENT_SECRET
    if not client_id or not client_secret:
        raise AuthError("Google OAuth client credentials are not configured.")
    return {
        "web": {
            "client_id": client_id,
            "client_secret": client_secret,
            "auth_uri": "https://accounts.google.com/o/oauth2/auth",
            "token_uri": "https://oauth2.googleapis.com/token",
            "redirect_uris": [config.get_redirect_uri()],
        }
    }


def _insecure_transport_enabled() -> bool:
    # http:// only; never for https redirect URIs.
    return config.get_redirect_uri().startswith("http://")


def _build_flow(code_verifier: str | None = None) -> Flow:
    flow = Flow.from_client_config(
        _client_config(), scopes=[SCOPE], redirect_uri=config.get_redirect_uri()
    )
    if code_verifier:
        flow.code_verifier = code_verifier
    return flow


def _store() -> dict[str, PendingLogin]:
    """Server-side registry: the actual cached dict (state -> PendingLogin).

    ``st.cache_resource`` holds one shared dict for the process; TTL and
    single-use eviction are handled manually by ``_prune`` (600 s TTL).
    """
    return _empty_store()


@st.cache_resource
def _empty_store() -> dict[str, PendingLogin]:
    return {}


def _prune(store: dict[str, PendingLogin], now: float) -> None:
    for key, entry in list(store.items()):
        if now - entry.created_at > STATE_TTL_SECONDS:
            del store[key]


def _get_store() -> dict[str, PendingLogin]:
    return _store()


def start_login() -> str:
    """Create a single-use, 10-minute PKCE login and return the consent URL."""
    if _insecure_transport_enabled():
        os.environ["OAUTHLIB_INSECURE_TRANSPORT"] = "1"

    flow = _build_flow()
    state = secrets.token_urlsafe(32)
    authorization_url, _ = flow.authorization_url(
        access_type="online",
        include_granted_scopes="false",
        state=state,
        prompt="select_account",
    )
    code_verifier = getattr(flow, "code_verifier", None)
    if not code_verifier:
        code_verifier = secrets.token_urlsafe(64)
        flow.code_verifier = code_verifier

    now = time.time()
    store = _get_store()
    _prune(store, now)
    store[state] = PendingLogin(state=state, code_verifier=code_verifier, created_at=now)
    st.session_state["gmail_pending_state"] = state
    return authorization_url


def _pop_state() -> PendingLogin | None:
    store = _get_store()
    key = st.query_params.get("state")
    if not key:
        _prune(store, time.time())
        return None
    pending = store.pop(key, None)  # single-use regardless of outcome
    _prune(store, time.time())
    st.query_params.pop("state", None)
    return pending


def _verify_granted_scope(scopes: list[str] | tuple[str, ...] | set[str]) -> None:
    granted = set(scopes or ())
    if granted != {SCOPE}:
        raise ScopeDenied(
            "Access denied: the Google account granted scopes other than "
            "'gmail.readonly' only."
        )


def _creds_from_response(creds: Credentials) -> Credentials:
    _verify_granted_scope(getattr(creds, "scopes", None) or [])
    if not creds.token:
        raise AuthError("Google returned no access token.")
    # access_type="online" means there is no refresh token. Any attempt to use
    # one must fail loudly rather than silently persisting a long-lived secret.
    if creds.refresh_token:
        raise AuthError("Unexpected refresh token received; refusing to use it.")
    return creds


def handle_callback() -> bool:
    """Process ``?code&state``; return True when credentials were stored."""
    code = st.query_params.get("code")
    pending = _pop_state()

    if not code:
        return False

    if pending is None:
        st.error("Login could not be completed. Please try connecting again.")
        st.query_params.clear()
        return False

    now = time.time()
    if now - pending.created_at > STATE_TTL_SECONDS:
        st.error("Login expired. Please try connecting again.")
        st.query_params.clear()
        return False

    try:
        flow = _build_flow(pending.code_verifier)
        flow.fetch_token(code=code)
        creds = _creds_from_response(Credentials(
            token=flow.credentials.token,
            refresh_token=None,
            token_uri=flow.credentials.token_uri,
            client_id=flow.credentials.client_id,
            client_secret=flow.credentials.client_secret,
            scopes=flow.credentials.scopes,
        ))
    except ScopeDenied:
        st.error("Access denied: this app only accepts the 'gmail.readonly' scope.")
        st.query_params.clear()
        return False
    except AuthError as exc:
        st.error(str(exc))
        st.query_params.clear()
        return False
    except Exception as exc:
        # Never log or show codes, tokens or secrets.
        st.error(f"Login failed ({type(exc).__name__}). Please try again.")
        st.query_params.clear()
        return False

    st.session_state["gmail_creds"] = creds
    st.session_state["gmail_connected_email"] = None
    st.session_state.pop("gmail_pending_state", None)
    st.query_params.clear()
    return True


def current_creds() -> Credentials | None:
    creds = st.session_state.get("gmail_creds")
    if creds is None:
        return None
    try:
        expired = bool(creds.expired and not creds.refresh_token)
    except Exception:
        expired = True
    if expired:
        st.session_state.pop("gmail_creds", None)
        st.session_state.pop("gmail_connected_email", None)
        st.session_state.pop("gmail_account", None)
        return None
    return creds


__all__ = [
    "ConnectedAccount",
    "PendingLogin",
    "GmailAuthServiceUnavailable",
    "SCOPE",
    "STATE_TTL_SECONDS",
    "connected_account",
    "current_creds",
    "handle_callback",
    "revoke_and_clear",
    "start_login",
]


def _masked_address(address: str) -> str:
    local, _, domain = address.partition("@")
    if not domain:
        return address[:1] + "***" if address else ""
    keep = local[:1] or "*"
    return f"{keep}***@{domain}"


def connected_account(creds: Credentials | None = None) -> str | None:
    """Return the masked connected address, cached in session state."""
    creds = creds or current_creds()
    if creds is None:
        return None

    cache_key = "gmail_account"
    cached = st.session_state.get(cache_key)
    if cached and cached.get("token") == creds.token:
        return cached["masked"]

    service = build_discovery("gmail", "v1", credentials=creds, cache_discovery=False)
    profile = service.users().getProfile(userId="me").execute()
    address = str(profile.get("emailAddress", "")).strip()
    if not address:
        return None
    masked = _masked_address(address)
    st.session_state[cache_key] = {"masked": masked, "token": creds.token}
    return masked


def revoke_and_clear() -> None:
    """Revoke the access token at Google and drop every gmail_* session key.

    The session is always wiped. A revocation failure is raised after wiping so
    callers can show a warning; a stale local token must never survive disconnect.
    """
    creds = st.session_state.get("gmail_creds")
    token = getattr(creds, "token", None) if creds is not None else None
    revoke_error: Exception | None = None

    if token:
        try:
            import httplib2

            http = httplib2.Http(timeout=15)
            resp, _body = http.request(
                REVOKE_URL,
                method="POST",
                body={"token": token},
            )
            if resp.status not in (200, 204, 400, 404):
                raise TokenRevocationFailed(f"revoke returned status {resp.status}")
        except TokenRevocationFailed as exc:
            revoke_error = exc
        except Exception as exc:
            revoke_error = TokenRevocationFailed(str(type(exc).__name__))

    for key in [k for k in st.session_state if k.startswith("gmail_")]:
        st.session_state.pop(key, None)

    if revoke_error is not None:
        raise revoke_error
    return True