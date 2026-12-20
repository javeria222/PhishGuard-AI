import time
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

import gmail_inbox.auth as auth
from gmail_inbox.errors import AuthExpired, ScopeDenied, TokenRevocationFailed


class FakeSession(dict):
    def pop(self, key, default=None):
        return super().pop(key, default)


class FakeQueryParams(dict):
    def clear(self):
        super().clear()


class FakeSt:
    def __init__(self, query=None):
        self.session_state = FakeSession()
        self.query_params = FakeQueryParams(query or {})
        self.errors = []
        self.warnings = []

        def _cache(fn=None, **kwargs):
            if fn is None:
                return lambda f: f
            store: dict = {}
            def accessor(*args, **kwargs):
                return store
            accessor.clear = store.clear
            return accessor

        self.cache_resource = _cache

    def error(self, msg):
        self.errors.append(msg)

    def warning(self, msg):
        self.warnings.append(msg)


def _creds(*, token="ya29.test", scopes=None, expired=False, refresh_token=None):
    return SimpleNamespace(
        token=token,
        scopes=scopes if scopes is not None else [auth.SCOPE],
        expired=expired,
        refresh_token=refresh_token,
        token_uri="https://oauth2.googleapis.com/token",
        client_id="cid",
        client_secret="secret",
    )


@pytest.fixture
def fake_st(monkeypatch):
    st = FakeSt()
    monkeypatch.setattr(auth, "st", st)
    # reset server-side store between tests
    auth._empty_store.clear()
    return st


def _make_flow(*, code_verifier="verifier-123", scopes=None, token="tok"):
    flow = MagicMock()
    flow.code_verifier = code_verifier
    flow.authorization_url.return_value = ("https://accounts.google.com/o/oauth2/auth?x=1", "state")
    flow.credentials = SimpleNamespace(
        token=token,
        refresh_token=None,
        token_uri="https://oauth2.googleapis.com/token",
        client_id="cid",
        client_secret="secret",
        scopes=scopes if scopes is not None else [auth.SCOPE],
    )
    return flow


def test_start_login_stores_state_and_verifier(fake_st, monkeypatch):
    flow = _make_flow(code_verifier="cv-1")
    monkeypatch.setattr(auth, "_build_flow", lambda code_verifier=None: flow)

    url = auth.start_login()

    assert url.startswith("https://accounts.google.com/")
    store = auth._get_store()
    assert len(store) == 1
    entry = next(iter(store.values()))
    assert entry.code_verifier == "cv-1"
    assert fake_st.session_state["gmail_pending_state"] == entry.state
    flow.authorization_url.assert_called_once()
    kwargs = flow.authorization_url.call_args.kwargs
    assert kwargs["access_type"] == "online"
    assert kwargs["include_granted_scopes"] == "false"
    assert kwargs["prompt"] == "select_account"
    assert kwargs["state"] == entry.state


def test_handle_callback_rejects_state_mismatch(fake_st, monkeypatch):
    fake_st.query_params["code"] = "auth-code"
    fake_st.query_params["state"] = "missing"
    flow = _make_flow()
    monkeypatch.setattr(auth, "_build_flow", lambda code_verifier=None: flow)

    ok = auth.handle_callback()

    assert ok is False
    assert fake_st.errors
    assert "gmail_creds" not in fake_st.session_state
    flow.fetch_token.assert_not_called()


def test_handle_callback_rejects_expired_state(fake_st, monkeypatch):
    store = auth._get_store()
    store["s1"] = auth.PendingLogin(state="s1", code_verifier="cv", created_at=time.time() - 601)
    fake_st.query_params["code"] = "auth-code"
    fake_st.query_params["state"] = "s1"
    flow = _make_flow()
    monkeypatch.setattr(auth, "_build_flow", lambda code_verifier=None: flow)

    ok = auth.handle_callback()

    assert ok is False
    assert any("expired" in e.lower() for e in fake_st.errors)
    assert "gmail_creds" not in fake_st.session_state
    flow.fetch_token.assert_not_called()


def test_handle_callback_rejects_wrong_scope(fake_st, monkeypatch):
    store = auth._get_store()
    store["s2"] = auth.PendingLogin(state="s2", code_verifier="cv", created_at=time.time())
    fake_st.query_params["code"] = "auth-code"
    fake_st.query_params["state"] = "s2"
    flow = _make_flow(scopes=["https://www.googleapis.com/auth/gmail.modify"])
    monkeypatch.setattr(auth, "_build_flow", lambda code_verifier=None: flow)

    ok = auth.handle_callback()

    assert ok is False
    assert fake_st.errors
    assert "gmail_creds" not in fake_st.session_state


def test_handle_callback_accepts_readonly_scope(fake_st, monkeypatch):
    store = auth._get_store()
    store["s3"] = auth.PendingLogin(state="s3", code_verifier="cv", created_at=time.time())
    fake_st.query_params["code"] = "auth-code"
    fake_st.query_params["state"] = "s3"
    flow = _make_flow(scopes=[auth.SCOPE])
    monkeypatch.setattr(auth, "_build_flow", lambda code_verifier=None: flow)

    ok = auth.handle_callback()

    assert ok is True
    assert fake_st.session_state["gmail_creds"].token == "tok"
    assert fake_st.query_params == {}


def test_current_creds_clears_expired_session(fake_st):
    fake_st.session_state["gmail_creds"] = _creds(expired=True)
    fake_st.session_state["gmail_account"] = {"masked": "j***@gmail.com", "token": "ya29.test"}

    creds = auth.current_creds()

    assert creds is None
    assert "gmail_creds" not in fake_st.session_state
    assert "gmail_account" not in fake_st.session_state


def test_connected_account_masks_address(fake_st):
    fake_st.session_state["gmail_creds"] = _creds()
    service = MagicMock()
    service.users().getProfile().execute.return_value = {"emailAddress": "javeria@gmail.com"}
    with patch("gmail_inbox.auth.build_discovery", return_value=service):
        masked = auth.connected_account()
    assert masked == "j***@gmail.com"


def test_revoke_and_clear_removes_gmail_keys(fake_st):
    fake_st.session_state["gmail_creds"] = _creds(token="ya29.live")
    fake_st.session_state["gmail_account"] = {"masked": "j***@gmail.com", "token": "ya29.live"}
    fake_st.session_state["gmail_other"] = "x"
    fake_st.session_state["keep"] = "y"

    fake_http = MagicMock()
    fake_http.request.return_value = (SimpleNamespace(status=200), b"")
    fake_httplib2 = MagicMock()
    fake_httplib2.Http.return_value = fake_http

    with patch.dict("sys.modules", {"httplib2": fake_httplib2}):
        auth.revoke_and_clear()

    assert all(not k.startswith("gmail_") for k in fake_st.session_state)
    assert fake_st.session_state["keep"] == "y"
    body = fake_http.request.call_args.kwargs["body"]
    assert body["token"] == "ya29.live"
