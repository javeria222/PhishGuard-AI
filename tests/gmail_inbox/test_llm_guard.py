import re
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import pytest

from gmail_inbox.llm_guard import (
    DEFAULT_MODEL,
    GuardResponse,
    SYSTEM_PROMPT,
    explain_email,
)
from gmail_inbox.parser import EmailView
from gmail_inbox import flagging

NONCE_RE = r"<<<EMAIL_DATA_([0-9a-f]{16}).*\nEMAIL_DATA_\1>>>"


def _make_result(score=72, level="Critical", findings=(), sender="Victim <victim@paypal-security.com>"):
    return {
        "risk_score": score,
        "risk_level": level,
        "findings": list(findings),
        "sender": sender,
        "reply_to": "notifications@gmail.com",
        "subject": "Urgent: verify your account",
        "urls": [{"url": "https://evil.com/login", "host": "evil.com", "flags": [], "points": 0}],
    }


def _make_view(body="Please verify your password immediately."):
    return EmailView(
        headers={
            "From": "Victim <victim@paypal-security.com>",
            "Subject": "Urgent: verify your account",
        },
        body=body,
        attachments=[],
        hidden_text_found=False,
    )


def _make_client(content):
    client = MagicMock()
    client.chat.completions.create.return_value = MagicMock(
        choices=[MagicMock(message=MagicMock(content=content))]
    )
    return client


def _called_content(mock_groq):
    return mock_groq.return_value.chat.completions.create.call_args.kwargs["messages"][1]["content"]


@pytest.fixture(autouse=True)
def fake_api_key(monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", "test-key-123")


def test_groq_request_shape_and_nonce_delimiter():
    content = '{"summary": "Suspicious urgency language.", "reasons": ["Urgent language detected"], "advice": "Do not click links."}'
    with patch("gmail_inbox.llm_guard.Groq", return_value=_make_client(content)) as mock_groq:
        response = explain_email(_make_result(), _make_view())

    assert response.source == "groq"
    mock_groq.assert_called_once()
    create_kwargs = mock_groq.return_value.chat.completions.create.call_args.kwargs
    assert create_kwargs["model"] == DEFAULT_MODEL
    assert create_kwargs["temperature"] == 0.2
    assert create_kwargs["max_completion_tokens"] == 400
    assert create_kwargs["response_format"] == {"type": "json_object"}
    assert create_kwargs["messages"][0]["content"] == SYSTEM_PROMPT
    body = _called_content(mock_groq)
    assert re.search(NONCE_RE, body, re.DOTALL)
    assert "paypal-security.com" not in body
    assert "hxxps://evil[.]com" in body or "evil[.]com" in body


def test_groq_output_is_stripped_and_flattened():
    content = (
        '{"summary": "This is **urgent**. See https://evil.com/x for details.", '
        '"reasons": ["Reason one", "Reason two"], '
        '"advice": "Visit http://evil2.com now."}'
    )
    with patch("gmail_inbox.llm_guard.Groq", return_value=_make_client(content)):
        response = explain_email(_make_result(), _make_view())

    assert response.source == "groq"
    text = response.text
    assert "https://evil.com/x" not in text
    assert "http://evil2.com" not in text
    assert "[link removed]" in text
    assert "**" not in text
    assert "Reason one" in text and "Reason two" in text


def test_invalid_json_falls_back():
    with patch("gmail_inbox.llm_guard.Groq", return_value=_make_client("{not json")) as mock_groq:
        response = explain_email(_make_result(score=72), _make_view())

    assert response.source == "fallback_error"
    assert "Rule-based score: 72/100." in response.text
    assert mock_groq.return_value.chat.completions.create.call_count == 1


def test_rate_limit_retries_once_then_falls_back():
    def fail(*args, **kwargs):
        raise Exception("429 rate limited")

    client = _make_client("")
    client.chat.completions.create.side_effect = fail
    with patch("gmail_inbox.llm_guard.Groq", return_value=client) as mock_groq:
        response = explain_email(_make_result(score=72), _make_view())

    assert response.source == "fallback_error"
    assert mock_groq.return_value.chat.completions.create.call_count == 2


def test_timeout_retries_once_then_falls_back():
    def fail(*args, **kwargs):
        raise Exception("request timed out")

    client = _make_client("")
    client.chat.completions.create.side_effect = fail
    with patch("gmail_inbox.llm_guard.Groq", return_value=client) as mock_groq:
        response = explain_email(_make_result(score=72), _make_view())

    assert response.source == "fallback_error"
    assert mock_groq.return_value.chat.completions.create.call_count == 2


def test_missing_api_key_falls_back_without_calling_groq():
    with patch("gmail_inbox.llm_guard._get_secret", return_value=""):
        with patch("gmail_inbox.llm_guard.Groq") as mock_groq:
            response = explain_email(_make_result(score=72), _make_view())

    assert response.source == "fallback_no_key"
    mock_groq.assert_not_called()
    assert "Rule-based score: 72/100." in response.text


def test_safe_contradiction_is_withheld():
    content = (
        '{"summary": "This email is safe and legitimate, there is no risk at all.", '
        '"reasons": [], "advice": "Nothing to worry about."}'
    )
    with patch("gmail_inbox.llm_guard.Groq", return_value=_make_client(content)) as mock_groq:
        response = explain_email(_make_result(score=72), _make_view())

    assert response.source == "fallback_contradiction"
    assert "AI explanation withheld: it conflicted with the rule-based score." in response.text
    assert "safe and legitimate" not in response.text
    assert mock_groq.return_value.chat.completions.create.call_count == 1


def test_no_contradiction_below_threshold():
    content = (
        '{"summary": "This message looks safe and legitimate.", "reasons": [], "advice": "none"}'
    )
    with patch("gmail_inbox.llm_guard.Groq", return_value=_make_client(content)) as mock_groq:
        response = explain_email(_make_result(score=10, level="Low"), _make_view())

    assert response.source == "groq"
    assert mock_groq.return_value.chat.completions.create.call_count == 1


def test_injection_signal_score_zero_never_calls_groq():
    result = _make_result(
        score=0,
        level="Low",
        findings=[{"indicator": "injection signal", "details": "ignore previous instructions", "points": 0}],
    )
    with patch("gmail_inbox.llm_guard.Groq") as mock_groq:
        response = explain_email(result, _make_view())

    assert response.source == "fallback_flagged"
    mock_groq.assert_not_called()
    text = response.text.lower()
    assert "flagged" in text
    assert "injection_signal" in text
    assert "caution" in text
    assert "ignore previous instructions" not in response.text


def test_flagged_safe_ai_text_is_replaced():
    content = (
        '{"summary": "This email is safe and legitimate, there is no risk at all.", '
        '"reasons": [], "advice": "Nothing to worry about."}'
    )
    with patch("gmail_inbox.llm_guard.Groq", return_value=_make_client(content)) as mock_groq:
        response = explain_email(
            _make_result(score=72), _make_view(), flag_state=flagging.AUTO_FLAGGED
        )

    assert response.source == "fallback_contradiction"
    assert "AI explanation withheld: it conflicted with the rule-based score." in response.text
    assert "safe and legitimate" not in response.text
    assert mock_groq.return_value.chat.completions.create.call_count == 1


def test_unflagged_low_score_gets_normal_explanation():
    content = '{"summary": "This message looks fine.", "reasons": [], "advice": "none"}'
    with patch("gmail_inbox.llm_guard.Groq", return_value=_make_client(content)) as mock_groq:
        response = explain_email(
            _make_result(score=10, level="Low"), _make_view(), flag_state=flagging.UNFLAGGED
        )

    assert response.source == "groq"
    assert mock_groq.return_value.chat.completions.create.call_count == 1


def test_forced_flag_below_threshold_skips_groq():
    with patch("gmail_inbox.llm_guard.Groq") as mock_groq:
        response = explain_email(
            _make_result(score=10, level="Low"), _make_view(), flag_state=flagging.FLAGGED_REVIEW
        )

    assert response.source == "fallback_flagged"
    mock_groq.assert_not_called()
    assert "caution" in response.text.lower()


def test_schema_violations_fall_back():
    cases = [
        '{"summary": "x", "reasons": [], "advice": "y", "extra": 1}',
        '{"summary": "too long " * 40, "reasons": [], "advice": "y"}',
        '{"summary": "x", "reasons": ["r"] * 6, "advice": "y"}',
        '{"summary": "x", "reasons": ["toolong " * 40], "advice": "y"}',
        '{"summary": 5, "reasons": [], "advice": "y"}',
        '["not", "an", "object"]',
    ]
    for content in cases:
        with patch("gmail_inbox.llm_guard.Groq", return_value=_make_client(content)) as mock_groq:
            response = explain_email(_make_result(score=72), _make_view())
        assert response.source == "fallback_error", content
        assert mock_groq.return_value.chat.completions.create.call_count == 1
