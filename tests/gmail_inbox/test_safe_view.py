from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import pytest

from gmail_inbox import safe_view
from gmail_inbox.flagging import FlagResult
from gmail_inbox.llm_guard import GuardResponse
from gmail_inbox.parser import AttachmentInfo, EmailView


class _RecordingSt:
    def __init__(self):
        self.calls = []

    def text(self, value):
        self.calls.append(("text", value))


def _entry(
    *,
    subject="Test subject",
    sender="Sender <sender@example.com>",
    score=72,
    level="Critical",
    findings=None,
    urls=None,
    attachments=None,
    malformed=False,
    indicators=None,
    badges=None,
):
    view = EmailView(
        headers={
            "From": sender,
            "To": "me@example.com",
            "Reply-To": "reply@example.com",
            "Return-Path": "<bounce@example.com>",
            "Subject": subject,
            "Date": "Mon, 01 Jan 2026 00:00:00 +0000",
            "Message-ID": "<abc@example.com>",
            "Authentication-Results": "spf=pass",
            "Received-SPF": "pass",
        },
        body="This is the body.",
        attachments=attachments or [],
        malformed=malformed,
        hidden_text_found=False,
    )
    result = {
        "risk_score": score,
        "risk_level": level,
        "verdict": "High concern",
        "findings": findings or [],
        "urls": urls or [],
    }
    flag = FlagResult(
        state="AUTO_FLAGGED" if score >= 45 else "UNFLAGGED",
        badges=badges or [],
        indicators=indicators or [],
    )
    return {"view": view, "result": result, "flag": flag}


def test_safe_view_renders_only_with_st_text(monkeypatch):
    fake = _RecordingSt()
    monkeypatch.setattr(safe_view, "st", fake)

    safe_view.render_summary(_entry())
    safe_view.render_inspection(_entry())

    assert fake.calls
    assert {name for name, _ in fake.calls} == {"text"}


def test_safe_view_truncates_long_subject_and_defangs_urls(monkeypatch):
    fake = _RecordingSt()
    monkeypatch.setattr(safe_view, "st", fake)

    entry = _entry(
        subject="A" * 500,
        findings=[
            {
                "indicator": "Suspicious URL characteristics",
                "details": "Visit https://evil.example/login now",
                "points": 20,
            }
        ],
        urls=[
            {
                "url": "https://evil.example/login",
                "host": "evil.example",
                "flags": ["Does not use HTTPS"],
                "points": 5,
            }
        ],
    )

    safe_view.render_summary(entry)
    summary = fake.calls[-1][1]
    assert "A" * 200 not in summary
    assert len(summary) <= safe_view.MAX_SENDER_CHARS + safe_view.MAX_SUBJECT_CHARS + 500

    safe_view.render_inspection(entry)
    text = fake.calls[-1][1]
    assert "hxxps://evil[.]example/login" in text
    assert "https://evil.example/login" not in text


def test_safe_view_never_shows_body_or_attachment_content(monkeypatch):
    fake = _RecordingSt()
    monkeypatch.setattr(safe_view, "st", fake)

    attachment = AttachmentInfo(
        filename="invoice.html",
        extension=".html",
        content_type="text/html",
        size=123,
        risky=True,
    )
    view = EmailView(
        headers={
            "From": "sender@example.com",
            "Reply-To": "reply@example.com",
            "Subject": "Invoice",
            "Date": "Mon, 01 Jan 2026 00:00:00 +0000",
        },
        body="SECRET_BODY_CONTENT_MARKER",
        attachments=[attachment],
        malformed=False,
        hidden_text_found=False,
    )
    result = {
        "risk_score": 72,
        "risk_level": "Critical",
        "verdict": "High concern",
        "findings": [],
        "urls": [],
    }
    flag = FlagResult(state="AUTO_FLAGGED", indicators=["risky_attachment"])
    response = GuardResponse(
        text="Explanation " + ("x" * 3000),
        source="groq",
    )

    safe_view.render_inspection(
        {"view": view, "result": result, "flag": flag},
        response,
    )
    text = fake.calls[-1][1]

    assert "SECRET_BODY_CONTENT_MARKER" not in text
    assert "invoice.html" in text
    assert "123 bytes" in text
    assert "x" * 3000 not in text
    assert len(text) < 4000


def test_safe_view_source_has_no_forbidden_render_calls():
    source = Path(safe_view.__file__).read_text(encoding="utf-8")
    for forbidden in (
        "unsafe_allow_html",
        "st.write(",
        "st.markdown(",
        "st.caption(",
    ):
        assert forbidden not in source