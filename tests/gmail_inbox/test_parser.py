import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import email
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.mime.base import MIMEBase
from email import encoders

import pytest

from gmail_inbox.parser import (
    EmailView,
    AttachmentInfo,
    HEADER_KEYS,
    RISKY_EXTENSIONS,
    parse_email,
)


def _build_email(text_parts=(), attachments=(), extra_headers=None) -> bytes:
    msg = MIMEMultipart("mixed")
    if extra_headers:
        for name, value in extra_headers.items():
            msg[name] = value
    for subtype, content in text_parts:
        msg.attach(MIMEText(content, _subtype=subtype))
    for filename, content_type, payload in attachments:
        part = MIMEBase("application", "octet-stream")
        part.set_payload(payload)
        encoders.encode_base64(part)
        part.add_header("Content-Disposition", "attachment", filename=filename)
        part.add_header("Content-Type", content_type)
        part.add_header("Content-Length", str(len(payload)))
        msg.attach(part)
    return msg.as_bytes()


def test_returns_email_view_with_exactly_nine_header_keys():
    raw = _build_email(
        text_parts=[("plain", "Hello world")],
        extra_headers={
            "From": "Alice <alice@example.com>",
            "To": "bob@example.com",
            "Reply-To": "reply@example.com",
            "Return-Path": "<bounce@example.com>",
            "Subject": "Check this out",
            "Date": "Mon, 01 Jan 2024 00:00:00 +0000",
            "Message-ID": "<abc123@example.com>",
            "Authentication-Results": "spf=pass dkim=pass",
            "Received-SPF": "pass",
        },
    )
    view = parse_email(raw)

    assert isinstance(view, EmailView)
    assert set(view.headers.keys()) == set(HEADER_KEYS)
    assert len(view.headers) == 9
    assert view.headers["From"] == "Alice <alice@example.com>"
    assert view.headers["Subject"] == "Check this out"
    assert view.headers["Authentication-Results"] == "spf=pass dkim=pass"
    assert view.body == "Hello world"
    assert view.malformed is False
    assert view.hidden_text_found is False


def test_plain_body_preferred_over_html():
    raw = _build_email(
        text_parts=[
            ("html", "<p><b>HTML</b></p>"),
            ("plain", "Plain text body"),
        ],
    )
    view = parse_email(raw)
    assert view.body == "Plain text body"
    assert "<b>" not in view.body


def test_html_only_body_is_captured():
    raw = _build_email(text_parts=[("html", "<p>Only HTML</p>")])
    view = parse_email(raw)
    assert "Only HTML" in view.body


def test_attachments_recorded_without_decoding():
    payload = b"base64-encoded-attachment-bytes"
    raw = _build_email(
        text_parts=[("plain", "See the attached invoice")],
        attachments=[("invoice.exe", "application/octet-stream", payload)],
    )
    view = parse_email(raw)

    assert len(view.attachments) == 1
    att = view.attachments[0]
    assert isinstance(att, AttachmentInfo)
    assert att.filename == "invoice.exe"
    assert att.extension == ".exe"
    assert att.content_type == "application/octet-stream"
    assert att.size == len(payload)
    assert att.risky is True
    # Attachment payload never decoded into the body.
    assert payload.decode("latin-1") not in view.body
    assert "base64-encoded-attachment-bytes" not in view.body


def test_attachment_metadata_from_headers_only():
    raw = _build_email(
        text_parts=[("plain", "hi")],
        attachments=[
            ("report.html", "text/html", b"<script>bad()</script>"),
            ("data.zip", "application/zip", b"PK\x03\x04"),
            ("safe.pdf", "application/pdf", b"%PDF"),
        ],
    )
    view = parse_email(raw)

    by_name = {att.filename: att for att in view.attachments}
    assert by_name["report.html"].size == len(b"<script>bad()</script>")
    assert by_name["report.html"].risky is True
    assert by_name["data.zip"].risky is True
    assert by_name["safe.pdf"].risky is False
    assert by_name["safe.pdf"].extension == ".pdf"


def test_risky_extension_set():
    expected = {
        ".html", ".htm", ".exe", ".js", ".scr", ".zip", ".iso", ".lnk",
        ".docm", ".xlsm", ".bat", ".vbs", ".ps1", ".jar", ".rar", ".7z",
    }
    assert RISKY_EXTENSIONS == expected


def test_empty_body_for_attachment_only_message():
    payload = b"x" * 50
    raw = _build_email(text_parts=(), attachments=[("file.bin", "application/octet-stream", payload)])
    view = parse_email(raw)
    assert view.body == ""
    assert len(view.attachments) == 1
    assert view.attachments[0].size == len(payload)


def test_bad_charset_uses_replace_and_never_crashes():
    raw = (
        b"From: a@b.com\r\n"
        b"To: c@d.com\r\n"
        b"Subject: x\r\n"
        b"Content-Type: text/plain; charset=\"utf-8\"\r\n"
        b"\r\n"
        b"valid \xff\xfe bytes"
    )
    view = parse_email(raw)
    assert view.malformed is False
    assert "\ufffd" in view.body


def test_unknown_charset_falls_back_and_never_crashes():
    raw = (
        b"From: a@b.com\r\n"
        b"To: c@d.com\r\n"
        b"Subject: x\r\n"
        b"Content-Type: text/plain; charset=\"no-such-charset\"\r\n"
        b"\r\n"
        b"hello world"
    )
    view = parse_email(raw)
    assert view.malformed is False
    assert view.body == "hello world"


def test_malformed_mime_yields_malformed_view(monkeypatch):
    def _raise(*args, **kwargs):
        raise RuntimeError("broken MIME")

    monkeypatch.setattr(email, "message_from_bytes", _raise)

    view = parse_email(b"this is not an email at all")

    assert view.malformed is True
    assert view.body == ""
    assert view.attachments == []
    assert set(view.headers.keys()) == set(HEADER_KEYS)
    assert all(value == "" for value in view.headers.values())


def test_garbage_input_never_crashes():
    view = parse_email(b"\xff\xfe\x00 random garbage not an email")
    assert isinstance(view, EmailView)
    assert isinstance(view.body, str)
    assert isinstance(view.headers, dict)
    assert set(view.headers.keys()) == set(HEADER_KEYS)


def test_message_without_text_parts_has_empty_body():
    raw = (
        b"From: a@b.com\r\n"
        b"To: c@d.com\r\n"
        b"Subject: x\r\n"
        b"Content-Type: image/png\r\n"
        b"Content-Disposition: attachment; filename=\"pic.png\"\r\n"
        b"Content-Length: 3\r\n"
        b"\r\n"
        b"PNG"
    )
    view = parse_email(raw)
    assert view.body == ""
    assert view.attachments[0].filename == "pic.png"
    assert view.attachments[0].extension == ".png"
    assert view.attachments[0].risky is False
