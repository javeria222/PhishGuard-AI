"""Gmail read-only listing and raw fetch (plan section 4.2).

The Gmail path never writes to disk and never calls any database function.
"""

from __future__ import annotations

import base64
from collections import Counter
from dataclasses import dataclass

import httplib2
from google_auth_httplib2 import AuthorizedHttp
from googleapiclient.discovery import build as build_discovery
from googleapiclient.errors import HttpError

from gmail_inbox import config
from gmail_inbox.errors import (
    AuthExpired,
    FetchTimeout,
    GmailUnavailable,
)

MAX_RESULTS_DEFAULT = 10
MAX_RESULTS_LIMIT = 20
MIN_RESULTS = 1


@dataclass(frozen=True)
class RawMessage:
    id: str
    raw_bytes: bytes


@dataclass(frozen=True)
class Skipped:
    """A single message that could not be fetched or decoded.

    ``reason`` never contains message content, headers, or tokens.
    """

    message_id: str
    reason: str


class _MessageSkipped(Exception):
    """A single message could not be fetched or decoded; record a skip reason.

    Kept distinct from ``GmailUnavailable`` so callers can tell a per-message
    skip (too large, decode failure, isolated fetch error) from errors that
    must propagate (``AuthExpired``, rate-limit/server errors).
    """

    def __init__(self, reason: str):
        self.reason = reason
        super().__init__(reason)


def build_service(creds) -> object:
    """Build an authorized Gmail service with a 15 s HTTP timeout."""
    http = AuthorizedHttp(
        creds,
        http=httplib2.Http(timeout=config.HTTP_TIMEOUT_SECONDS),
    )
    return build_discovery(
        "gmail",
        "v1",
        http=http,
        cache_discovery=False,
    )


def _clamp(n) -> int:
    try:
        value = int(n)
    except (TypeError, ValueError):
        value = MAX_RESULTS_DEFAULT
    return max(MIN_RESULTS, min(MAX_RESULTS_LIMIT, value))


def _is_rate_limit_or_server(status: int) -> bool:
    return status == 429 or 500 <= status <= 599


def _wrap_http_error(exc: HttpError) -> Exception:
    status = getattr(exc, "status", None)
    if status is None:
        resp = getattr(exc, "resp", None)
        status = getattr(resp, "status", None)
    if status == 401:
        err = AuthExpired("The Google access token expired; reconnect Gmail.")
    elif _is_rate_limit_or_server(int(status or 0)):
        err = GmailUnavailable(f"Gmail returned {status}; try again shortly.")
    else:
        err = GmailUnavailable(f"Gmail request failed ({status or 'unknown status'}).")
    err.status = status  # type: ignore[attr-defined]
    return err


def _is_timeout(exc: Exception) -> bool:
    if isinstance(exc, (FetchTimeout, TimeoutError)):
        return True
    if isinstance(exc, OSError) and isinstance(exc, httplib2.HttpLib2Error):
        return True
    return "timeout" in type(exc).__name__.lower()


def _fetch_one(service, message_id: str) -> RawMessage:
    try:
        message = (
            service.users()
            .messages()
            .get(userId="me", id=message_id, format="raw")
            .execute(num_retries=2)
        )
    except HttpError as exc:
        raise _wrap_http_error(exc) from exc
    except Exception as exc:
        if _is_timeout(exc):
            raise FetchTimeout("Gmail request timed out.") from exc
        raise GmailUnavailable(f"Gmail request failed ({type(exc).__name__}).") from exc

    raw = message.get("raw")
    if not raw:
        raise _MessageSkipped("decode failed")
    padding = "=" * (-len(raw) % 4)
    try:
        raw_bytes = base64.urlsafe_b64decode(raw + padding)
    except Exception as exc:
        raise _MessageSkipped("decode failed") from exc
    return RawMessage(id=message_id, raw_bytes=raw_bytes)


def _list_message_ids(service, n: int) -> list[str]:
    try:
        request = (
            service.users()
            .messages()
            .list(
                userId="me",
                labelIds=["INBOX"],
                maxResults=n,
            )
        )
        response = request.execute(num_retries=2)
        return [item["id"] for item in (response.get("messages") or [])]
    except HttpError as exc:
        raise _wrap_http_error(exc) from exc
    except Exception as exc:
        if _is_timeout(exc):
            raise FetchTimeout("Gmail request timed out.") from exc
        raise GmailUnavailable(f"Gmail request failed ({type(exc).__name__}).") from exc


def _fetch_failure_reason(exc: Exception) -> str:
    status = getattr(exc, "status", None)
    if status is not None:
        return f"fetch failed: HttpError {status}"
    return f"fetch failed: {type(exc).__name__}"


def _most_common_reason(skipped: list[Skipped]) -> str:
    return Counter(message.reason for message in skipped).most_common(1)[0][0]


def fetch_recent(creds, n: int = MAX_RESULTS_DEFAULT) -> list[RawMessage]:
    """Return up to ``n`` newest INBOX messages as raw bytes.

    ``n`` is clamped to 1-20. Per-message size caps are applied by the caller
    (``parse_email``/``reader.fetch_recent_capped``); this function keeps only
    the listing and fetch contract from the plan.
    """
    limit = _clamp(n)
    service = build_service(creds)
    ids = _list_message_ids(service, limit)
    return [_fetch_one(service, message_id) for message_id in ids]


def fetch_recent_capped(creds, n: int = MAX_RESULTS_DEFAULT) -> tuple[list[RawMessage], list[Skipped]]:
    """Fetch up to ``n`` INBOX messages, skipping per-message failures.

    Returns ``(messages, skipped)`` where each skipped entry carries the
    message id and a reason such as ``"too large"``,
    ``"fetch failed: HttpError <status>"``, or ``"decode failed"``. Reasons
    never contain message content, headers, or tokens.

    ``AuthExpired`` propagates. Rate-limit and server errors propagate
    instead of being swallowed one message at a time. If the listing returned
    ids but every message failed, raise ``GmailUnavailable`` with the most
    common skip reason instead of returning an empty list.
    """
    limit = _clamp(n)
    service = build_service(creds)
    ids = _list_message_ids(service, limit)
    messages: list[RawMessage] = []
    skipped: list[Skipped] = []
    last_exc: Exception | None = None
    for message_id in ids:
        try:
            message = _fetch_one(service, message_id)
        except AuthExpired:
            raise
        except _MessageSkipped as exc:
            skipped.append(Skipped(message_id=message_id, reason=exc.reason))
            continue
        except GmailUnavailable as exc:
            # Rate-limit and server errors mean the service itself is down;
            # do not swallow them as isolated per-message skips.
            status = getattr(exc, "status", None)
            if status is not None and _is_rate_limit_or_server(int(status)):
                raise
            skipped.append(
                Skipped(message_id=message_id, reason=_fetch_failure_reason(exc))
            )
            last_exc = exc
            continue
        except FetchTimeout as exc:
            skipped.append(
                Skipped(message_id=message_id, reason=_fetch_failure_reason(exc))
            )
            last_exc = exc
            continue
        except Exception as exc:  # pragma: no cover - defensive; _fetch_one wraps its own errors
            skipped.append(
                Skipped(message_id=message_id, reason=_fetch_failure_reason(exc))
            )
            last_exc = exc
            continue

        if len(message.raw_bytes) > config.MAX_BYTES:
            skipped.append(Skipped(message_id=message_id, reason="too large"))
            continue
        messages.append(message)

    if ids and not messages:
        reason = _most_common_reason(skipped)
        raise GmailUnavailable(reason) from last_exc
    return messages, skipped