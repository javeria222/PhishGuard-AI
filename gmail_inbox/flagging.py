"""Deterministic flag evaluation for the Gmail Inbox path.

Maps the existing analyzer finding labels (owned by app.py, which is never
imported here) to stable indicator IDs, then adds the checks this module
owns: display-name mismatch, risky attachments, hidden text and injection
signals. The risk score is never changed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from email.utils import parseaddr
from typing import Iterable

from gmail_inbox.parser import EmailView
from gmail_inbox.sanitizer import injection_signals


# app.py finding label -> indicator ID. app.py is intentionally never imported.
FINDING_LABEL_TO_INDICATOR = {
    "Sender address unavailable": "sender_address_unavailable",
    "Sender and Reply-To domains differ": "reply_to_domain_mismatch",
    "SPF authentication fail": "spf_authentication_fail",
    "SPF authentication softfail": "spf_authentication_softfail",
    "SPF authentication permerror": "spf_authentication_permerror",
    "DKIM authentication fail": "dkim_authentication_fail",
    "DKIM authentication softfail": "dkim_authentication_softfail",
    "DKIM authentication permerror": "dkim_authentication_permerror",
    "DMARC authentication fail": "dmarc_authentication_fail",
    "DMARC authentication softfail": "dmarc_authentication_softfail",
    "DMARC authentication permerror": "dmarc_authentication_permerror",
    "Urgent language": "urgency_language",
    "Account threat": "account_threat",
    "Credential request": "credential_request",
    "Payment or prize lure": "payment_or_prize_lure",
    "Sensitive information request": "sensitive_information_request",
    "Unusual secrecy or pressure": "unusual_secrecy_or_pressure",
    "Suspicious URL characteristics": "suspicious_url",
    "Multiple links": "multiple_links",
}

_URGENCY_IDS = frozenset({"urgency_language"})
_CREDENTIAL_IDS = frozenset({"credential_request", "sensitive_information_request"})

UNFLAGGED = "UNFLAGGED"
AUTO_FLAGGED = "AUTO_FLAGGED"
FLAGGED_REVIEW = "FLAGGED_REVIEW"
DISMISSED = "DISMISSED"


def slugify(label: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", label.strip().lower()).strip("_")


def map_indicators(labels: Iterable[str]) -> list[str]:
    ids = [FINDING_LABEL_TO_INDICATOR.get(label, slugify(label)) for label in labels]
    return list(dict.fromkeys(ids))


@dataclass(frozen=True)
class FlagSignals:
    injection_signals: list[str] = field(default_factory=list)
    risky_attachments: list[str] = field(default_factory=list)
    hidden_text: bool = False
    display_name_mismatch: bool = False


@dataclass(frozen=True)
class FlagResult:
    state: str
    badges: list[str] = field(default_factory=list)
    indicators: list[str] = field(default_factory=list)
    forced_by: list[str] = field(default_factory=list)


def signals_from_email(view: EmailView, finding_labels: Iterable[str], body_text: str = "") -> FlagSignals:
    display_name, address = parseaddr(view.headers.get("From", "") or "")
    sender_domain = address.rsplit("@", 1)[-1].lower() if "@" in address else ""
    mismatch = False
    if sender_domain and display_name:
        domains = re.findall(r"[A-Za-z0-9][A-Za-z0-9.\-]*[A-Za-z0-9]\.[A-Za-z]{2,}", display_name)
        if domains:
            mismatch = all(domain.lower() != sender_domain for domain in domains)
    return FlagSignals(
        injection_signals=injection_signals(body_text or ""),
        risky_attachments=[att.filename for att in view.attachments if att.risky],
        hidden_text=bool(view.hidden_text_found),
        display_name_mismatch=mismatch,
    )


def evaluate_flag(score, category, indicators, signals, user_action: str | None = None) -> FlagResult:
    score = int(score)
    ids = map_indicators(indicators)
    sig = signals if isinstance(signals, FlagSignals) else FlagSignals(**dict(signals or {}))

    badges: list[str] = []
    forced: list[str] = []
    state = UNFLAGGED

    if score >= 45:
        state = AUTO_FLAGGED
        badges.append("Auto-flagged: score >= 45 (High/Critical)")

    urgency = bool(_URGENCY_IDS & set(ids))
    credential = bool(_CREDENTIAL_IDS & set(ids))

    if sig.display_name_mismatch:
        ids.append("display_name_mismatch")
        badges.append("Display name domain differs from sender domain")
        if urgency or credential:
            forced.append("display_name_mismatch_with_trigger")
            badges.append("Display-name mismatch with credential or urgency language")
            state = AUTO_FLAGGED

    if sig.injection_signals:
        ids.append("injection_signal")
        badges.append("Prompt-injection signal(s): " + ", ".join(sig.injection_signals))
        state = AUTO_FLAGGED
        forced.append("injection_signals")

    if sig.risky_attachments:
        ids.append("risky_attachment")
        badges.append("Risky attachment(s): " + ", ".join(sig.risky_attachments))
        if urgency:
            forced.append("risky_attachment_with_urgency")
            badges.append("Risky attachment with urgency language")
            state = AUTO_FLAGGED

    if sig.hidden_text:
        ids.append("hidden_text")
        badges.append("Hidden text detected in HTML body")

    ids = list(dict.fromkeys(ids))

    if user_action == DISMISSED:
        state = DISMISSED
    elif user_action == FLAGGED_REVIEW:
        state = FLAGGED_REVIEW

    return FlagResult(state=state, badges=badges, indicators=ids, forced_by=forced)
