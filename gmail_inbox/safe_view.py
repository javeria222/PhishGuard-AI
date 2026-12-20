"""Plain-text-only rendering for the Gmail Inbox.

Every email-derived string and every piece of LLM output is rendered with
``st.text``. Nothing here uses markdown, HTML, captions, or writes, and no
email body or attachment content is ever displayed.
"""

from __future__ import annotations

import re
from typing import Any, Iterable

import streamlit as st

from gmail_inbox.sanitizer import clean_text, defang_url

MAX_FIELD_CHARS = 300
MAX_SUBJECT_CHARS = 160
MAX_SENDER_CHARS = 120
MAX_DETAIL_CHARS = 500
MAX_URL_CHARS = 300
MAX_EXPLANATION_CHARS = 2000

_URL_RE = re.compile(r"(?i)\b(?:https?://|www\.)[^\s<>\"']+")


def _clean(value: object, limit: int) -> str:
    if value is None:
        return ""
    text = clean_text(str(value))
    if len(text) > limit:
        text = text[: max(0, limit - 1)] + "…"
    return text


def _defang_urls(text: str) -> str:
    def replace(match: re.Match[str]) -> str:
        url = match.group(0).rstrip(".,;:!?)\\]}")
        if url.lower().startswith("www."):
            url = "http://" + url
        return defang_url(url)

    return _URL_RE.sub(replace, text)


def _clean_urls(value: object, limit: int) -> str:
    if value is None:
        return ""
    return _clean(_defang_urls(str(value)), limit)


def _show(lines: Iterable[str]) -> None:
    st.text("\n".join(line for line in lines if line is not None))


def _source_label(response: Any) -> str:
    source = str(getattr(response, "source", ""))
    if source == "groq":
        return "Groq explanation"
    if source.startswith("fallback_contradiction"):
        return "Rule-based fallback (AI output conflicted with the score)"
    if source.startswith("fallback_no_key"):
        return "Rule-based fallback (no Groq API key)"
    if source.startswith("fallback_error"):
        return "Rule-based fallback (Groq request failed)"
    return "Rule-based fallback"


def render_summary(entry: dict) -> None:
    """Show the compact sender/subject/score/category/flag line."""
    view = entry["view"]
    result = entry["result"]
    flag = entry["flag"]
    score = int(result.get("risk_score", 0))

    lines = [
        f"Sender: {_clean_urls(view.headers.get('From', ''), MAX_SENDER_CHARS)}",
        f"Reply-To: {_clean_urls(view.headers.get('Reply-To', ''), MAX_SENDER_CHARS)}",
        f"Subject: {_clean(view.headers.get('Subject', ''), MAX_SUBJECT_CHARS)}",
        (
            f"Score: {score}/100 · {result.get('risk_level', '')} · "
            f"{result.get('verdict', '')}"
        ),
        f"Flag: {flag.state}",
    ]
    if flag.badges:
        lines.append("Badges: " + _clean("; ".join(flag.badges), 500))
    if view.malformed:
        lines.append("Malformed message: the message could not be parsed completely.")
    _show(lines)


def render_inspection(entry: dict, explanation: Any = None) -> None:
    """Show the rule-based inspection details and, when provided, the LLM text."""
    view = entry["view"]
    result = entry["result"]
    flag = entry["flag"]
    score = int(result.get("risk_score", 0))

    lines = [
        f"Sender: {_clean_urls(view.headers.get('From', ''), MAX_SENDER_CHARS)}",
        f"Reply-To: {_clean_urls(view.headers.get('Reply-To', ''), MAX_SENDER_CHARS)}",
        f"Return-Path: {_clean_urls(view.headers.get('Return-Path', ''), MAX_SENDER_CHARS)}",
        f"Subject: {_clean(view.headers.get('Subject', ''), MAX_SUBJECT_CHARS)}",
        f"Date: {_clean(view.headers.get('Date', ''), MAX_FIELD_CHARS)}",
        (
            f"Score: {score}/100 · {result.get('risk_level', '')} · "
            f"{result.get('verdict', '')}"
        ),
        f"Flag: {flag.state}",
    ]
    if flag.badges:
        lines.append("Badges: " + _clean("; ".join(flag.badges), 500))
    if view.malformed:
        lines.append("Malformed message: the message could not be parsed completely.")

    auth_results = view.headers.get("Authentication-Results", "")
    spf = view.headers.get("Received-SPF", "")
    if auth_results or spf:
        lines.append("Authentication: " + _clean(auth_results or "", MAX_FIELD_CHARS))
        if spf:
            lines.append("Received-SPF: " + _clean(spf, MAX_FIELD_CHARS))

    lines.append("Rule-based indicators: " + (", ".join(flag.indicators) or "None"))

    findings = result.get("findings") or []
    if findings:
        lines.append("Findings:")
        for finding in findings[:20]:
            if not isinstance(finding, dict):
                continue
            indicator = _clean(finding.get("indicator", ""), MAX_FIELD_CHARS)
            details = _clean_urls(finding.get("details", ""), MAX_DETAIL_CHARS)
            points = finding.get("points", "")
            lines.append(f"- {indicator} ({points} points): {details}")
    else:
        lines.append("Findings: None")

    urls = result.get("urls") or []
    if urls:
        lines.append("URLs:")
        for item in urls[:20]:
            if not isinstance(item, dict):
                continue
            url = _clean_urls(item.get("url", ""), MAX_URL_CHARS)
            host = _clean(item.get("host", ""), MAX_FIELD_CHARS)
            flags = "; ".join(str(part) for part in (item.get("flags") or []))
            suffix = f" (host: {host or 'unknown'}: {flags})" if flags else f" (host: {host or 'unknown'})"
            lines.append(f"- {url}{suffix}")
    else:
        lines.append("URLs: None")

    attachments = view.attachments or []
    if attachments:
        lines.append("Attachments (names and sizes only; contents are never read):")
        for attachment in attachments[:20]:
            filename = _clean(getattr(attachment, "filename", ""), MAX_FIELD_CHARS)
            extension = _clean(getattr(attachment, "extension", ""), 20)
            content_type = _clean(getattr(attachment, "content_type", ""), 100)
            size = getattr(attachment, "size", 0)
            risky = getattr(attachment, "risky", False)
            lines.append(
                f"- {filename} ({extension or 'none'}, {content_type}, "
                f"{size} bytes, risky={'yes' if risky else 'no'})"
            )
    else:
        lines.append("Attachments: None")

    if explanation is not None:
        lines.append("")
        lines.append("Rule-based indicators: " + (", ".join(flag.indicators) or "None"))
        lines.append("AI explanation: " + _clean(getattr(explanation, "text", ""), MAX_EXPLANATION_CHARS))
        lines.append(f"Source: {_source_label(explanation)}")
    else:
        lines.append("AI explanation: not loaded yet.")

    _show(lines)


def render_explanation(response: Any, indicators: Iterable[str]) -> None:
    """Show the cached LLM response and the indicator list as plain text."""
    labels = [str(item) for item in indicators if str(item)]
    lines = [
        "Rule-based indicators: " + (", ".join(labels) if labels else "None"),
        "AI explanation: " + _clean(getattr(response, "text", ""), MAX_EXPLANATION_CHARS),
        f"Source: {_source_label(response)}",
    ]
    _show(lines)