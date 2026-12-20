"""Parser for the Gmail Inbox path.

Converts raw RFC 822 / ``.eml`` bytes into a safe :class:`EmailView`.
Attachments are never decoded: only filename, extension and header-declared
size are recorded. A parse failure returns an ``EmailView`` marked
``malformed=True`` instead of raising.
"""

from __future__ import annotations

import email
from email import policy
from dataclasses import dataclass, field
from pathlib import Path

HEADER_KEYS = (
    "From",
    "To",
    "Reply-To",
    "Return-Path",
    "Subject",
    "Date",
    "Message-ID",
    "Authentication-Results",
    "Received-SPF",
)

RISKY_EXTENSIONS = frozenset({
    ".html", ".htm", ".exe", ".js", ".scr", ".zip", ".iso", ".lnk",
    ".docm", ".xlsm", ".bat", ".vbs", ".ps1", ".jar", ".rar", ".7z",
})


@dataclass
class AttachmentInfo:
    filename: str
    extension: str
    content_type: str
    size: int
    risky: bool


@dataclass
class EmailView:
    headers: dict
    body: str
    attachments: list[AttachmentInfo] = field(default_factory=list)
    malformed: bool = False
    hidden_text_found: bool = False


def parse_email(raw) -> EmailView:
    """Parse raw email bytes into an :class:`EmailView`."""
    headers = {name: "" for name in HEADER_KEYS}

    try:
        msg = email.message_from_bytes(raw, policy=policy.default)
    except Exception:
        return EmailView(headers=headers, body="", attachments=[], malformed=True)

    try:
        for name in HEADER_KEYS:
            value = msg.get(name)
            headers[name] = str(value) if value is not None else ""
    except Exception:
        pass

    body = ""
    attachments: list[AttachmentInfo] = []

    try:
        body_part = msg.get_body(preferencelist=("plain", "html"))
    except Exception:
        body_part = None

    if body_part is not None and body_part.get_content_disposition() != "attachment":
        body = _decode_part(body_part)

    for part in msg.walk():
        if part.get_content_maintype() == "multipart":
            continue
        if part.get_content_disposition() == "attachment":
            attachments.append(_build_attachment(part))

    return EmailView(
        headers=headers,
        body=body,
        attachments=attachments,
        malformed=False,
        hidden_text_found=False,
    )


def _decode_part(part) -> str:
    try:
        payload = part.get_payload(decode=True)
        if payload is None:
            value = part.get_payload()
            return value if isinstance(value, str) else ""
        charset = part.get_content_charset() or "utf-8"
        try:
            return payload.decode(charset, errors="replace")
        except (LookupError, UnicodeDecodeError):
            return payload.decode("utf-8", errors="replace")
    except Exception:
        return ""


def _build_attachment(part) -> AttachmentInfo:
    filename = part.get_filename() or part.get_content_params().get("name") or ""
    extension = Path(filename).suffix.lower()
    content_type = part.get_content_type() or "application/octet-stream"

    size = 0
    try:
        size = int(part.get("Content-Length") or 0)
    except (TypeError, ValueError):
        size = 0

    return AttachmentInfo(
        filename=filename,
        extension=extension,
        content_type=content_type,
        size=size,
        risky=extension in RISKY_EXTENSIONS,
    )
