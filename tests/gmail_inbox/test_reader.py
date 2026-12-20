import base64
from unittest.mock import MagicMock

import google.oauth2.credentials
import httplib2
import pytest
from googleapiclient.errors import HttpError

import gmail_inbox.reader as reader
from gmail_inbox.errors import AuthExpired, FetchTimeout, GmailUnavailable


class _Resp:
    def __init__(self, status, reason="err"):
        self.status = status
        self.reason = reason


def _http_error(status):
    return HttpError(_Resp(status), b"{}")


def _service(message_raw=b"Subject: hi\n\nhello", list_ids=None, get_error=None, list_error=None):
    svc = MagicMock()
    users = svc.users.return_value
    messages = users.messages.return_value

    if list_error is not None:
        messages.list.return_value.execute.side_effect = list_error
    else:
        ids = list_ids if list_ids is not None else ["m1"]
        messages.list.return_value.execute.return_value = {
            "messages": [{"id": i} for i in ids]
        }

    if get_error is not None:
        messages.get.return_value.execute.side_effect = get_error
    else:
        encoded = base64.urlsafe_b64encode(message_raw).decode().rstrip("=")
        messages.get.return_value.execute.return_value = {"id": "m1", "raw": encoded}

    return svc


def _capped_service(list_ids, get_results):
    """Fake Gmail service for fetch_recent_capped.

    get_results maps message id -> raw bytes (encoded here), a pre-encoded
    string, or an exception to raise from ``execute``.
    """
    svc = MagicMock()
    users = svc.users.return_value
    messages = users.messages.return_value

    messages.list.return_value.execute.return_value = {
        "messages": [{"id": i} for i in list_ids]
    }

    def _get(*, userId, id, format):
        result = get_results[id]
        message = MagicMock()
        if isinstance(result, Exception):
            message.execute.side_effect = result
        elif isinstance(result, str):
            message.execute.return_value = {"id": id, "raw": result}
        else:
            encoded = base64.urlsafe_b64encode(result).decode().rstrip("=")
            message.execute.return_value = {"id": id, "raw": encoded}
        return message

    messages.get.side_effect = _get
    return svc


def test_fetch_recent_clamps_and_returns_raw_bytes(monkeypatch):
    svc = _service(message_raw=b"From: a@example.com\nSubject: x\n\nbody")
    monkeypatch.setattr(reader, "build_service", lambda creds: svc)

    messages = reader.fetch_recent(object(), n=999)

    assert len(messages) == 1
    assert messages[0].id == "m1"
    assert b"Subject: x" in messages[0].raw_bytes
    list_kwargs = svc.users().messages().list.call_args.kwargs
    assert list_kwargs["maxResults"] == 20
    assert list_kwargs["labelIds"] == ["INBOX"]
    get_kwargs = svc.users().messages().get.call_args.kwargs
    assert get_kwargs["format"] == "raw"
    assert get_kwargs["id"] == "m1"


def test_fetch_recent_401_raises_auth_expired(monkeypatch):
    svc = _service(list_error=_http_error(401))
    monkeypatch.setattr(reader, "build_service", lambda creds: svc)

    with pytest.raises(AuthExpired):
        reader.fetch_recent(object(), n=10)


def test_fetch_recent_429_raises_unavailable(monkeypatch):
    svc = _service(list_error=_http_error(429))
    monkeypatch.setattr(reader, "build_service", lambda creds: svc)

    with pytest.raises(GmailUnavailable):
        reader.fetch_recent(object(), n=10)


def test_fetch_recent_5xx_raises_unavailable(monkeypatch):
    svc = _service(get_error=_http_error(503))
    monkeypatch.setattr(reader, "build_service", lambda creds: svc)

    with pytest.raises(GmailUnavailable):
        reader.fetch_recent(object(), n=10)


def test_fetch_recent_timeout_maps_to_fetch_timeout(monkeypatch):
    svc = _service(list_error=TimeoutError("timed out"))
    monkeypatch.setattr(reader, "build_service", lambda creds: svc)

    with pytest.raises(FetchTimeout):
        reader.fetch_recent(object(), n=10)


def test_fetch_recent_capped_skips_oversized(monkeypatch):
    small = b"Subject: small\n\nok"
    big = b"X" * (reader.config.MAX_BYTES + 1)

    svc = _capped_service(["small", "big"], {"small": small, "big": big})
    monkeypatch.setattr(reader, "build_service", lambda creds: svc)

    got, skipped = reader.fetch_recent_capped(object(), n=10)

    assert [m.id for m in got] == ["small"]
    assert skipped == [reader.Skipped(message_id="big", reason="too large")]


def test_fetch_recent_capped_all_fetches_raise_raises_unavailable(monkeypatch):
    error = _http_error(403)
    svc = _capped_service(
        ["m1", "m2", "m3"],
        {"m1": error, "m2": error, "m3": error},
    )
    monkeypatch.setattr(reader, "build_service", lambda creds: svc)

    with pytest.raises(GmailUnavailable) as excinfo:
        reader.fetch_recent_capped(object(), n=10)

    assert str(excinfo.value) == "fetch failed: HttpError 403"


def test_fetch_recent_capped_one_oversized_two_ok(monkeypatch):
    small = b"Subject: small\n\nok"
    big = b"X" * (reader.config.MAX_BYTES + 1)

    svc = _capped_service(
        ["big", "ok1", "ok2"],
        {"big": big, "ok1": small, "ok2": b"Subject: hi\n\nbody"},
    )
    monkeypatch.setattr(reader, "build_service", lambda creds: svc)

    messages, skipped = reader.fetch_recent_capped(object(), n=10)

    assert len(messages) == 2
    assert [m.id for m in messages] == ["ok1", "ok2"]
    assert skipped == [reader.Skipped(message_id="big", reason="too large")]


def test_fetch_recent_capped_decode_failed_is_skipped(monkeypatch):
    # "Y" plus padding is invalid base64; urlsafe_b64decode raises binascii.Error.
    svc = _capped_service(["bad", "ok1"], {"bad": "Y", "ok1": b"Subject: ok\n\nok"})
    monkeypatch.setattr(reader, "build_service", lambda creds: svc)

    messages, skipped = reader.fetch_recent_capped(object(), n=10)

    assert [m.id for m in messages] == ["ok1"]
    assert skipped == [reader.Skipped(message_id="bad", reason="decode failed")]


def test_fetch_recent_capped_auth_expired_propagates(monkeypatch):
    small = b"Subject: ok\n\nok"
    svc = _capped_service(
        ["ok1", "expired"],
        {"ok1": small, "expired": _http_error(401)},
    )
    monkeypatch.setattr(reader, "build_service", lambda creds: svc)

    with pytest.raises(AuthExpired):
        reader.fetch_recent_capped(object(), n=10)


def test_fetch_recent_capped_rate_limit_propagates(monkeypatch):
    error = _http_error(429)
    svc = _capped_service(
        ["m1", "m2", "m3"],
        {"m1": error, "m2": error, "m3": error},
    )
    monkeypatch.setattr(reader, "build_service", lambda creds: svc)

    with pytest.raises(GmailUnavailable):
        reader.fetch_recent_capped(object(), n=10)


def test_build_service_static_discovery_without_network(monkeypatch):
    def _forbidden(*args, **kwargs):
        raise AssertionError("build_service must not perform network requests")

    monkeypatch.setattr(httplib2.Http, "request", _forbidden)
    creds = google.oauth2.credentials.Credentials(token="dummy")

    service = reader.build_service(creds)

    assert service is not None
    assert service.users is not None