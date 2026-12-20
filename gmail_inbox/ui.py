"""Gmail Inbox tab UI (plan section 4.7, Part A C3-C6 and C12).

The tab is read-only: it never writes to the database and never calls the
application's database-save function. All email-derived and LLM text is
rendered through ``gmail_inbox.safe_view`` with ``st.text`` only.
"""

from __future__ import annotations

import hashlib
from collections import Counter

import streamlit as st

from gmail_inbox import auth, config, flagging, llm_guard, reader
from gmail_inbox.errors import AuthExpired, FetchTimeout, GmailUnavailable
from gmail_inbox.parser import parse_email
from gmail_inbox import safe_view

BANNER = (
    "Read-only Gmail access. Emails are processed in this browser session and "
    "are not saved. Only a short sanitized excerpt of an email you choose to "
    "Inspect is sent to Groq. Flags are advisory and stay in PhishGuard, not "
    "in Gmail."
)

DEFAULT_FETCH = 10
MAX_FETCH = 20
MAX_REASON_CHARS = 120


def _message_key(message_id: str) -> str:
    material = (config.HASH_SALT or "") + str(message_id)
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:16]


def _build_entry(raw, analyze_fn) -> dict:
    view = parse_email(raw.raw_bytes)
    result = analyze_fn(view.headers, view.body)
    if not isinstance(result, dict):
        raise ValueError("analyze_fn did not return a result")

    labels = [
        str(finding.get("indicator", ""))
        for finding in (result.get("findings") or [])
        if isinstance(finding, dict)
    ]
    if view.malformed:
        labels = labels + ["Malformed message"]

    signals = flagging.signals_from_email(view, labels, view.body)
    flag = flagging.evaluate_flag(
        int(result.get("risk_score", 0)),
        str(result.get("risk_level", "")),
        labels,
        signals,
    )

    return {
        "message_id": raw.id,
        "key": _message_key(raw.id),
        "view": view,
        "result": result,
        "flag": flag,
    }


def _fetch_and_store(creds, n: int, analyze_fn) -> None:
    messages, skipped = reader.fetch_recent_capped(creds, n)
    entries: dict[str, dict] = {}
    for raw in messages:
        entry = _build_entry(raw, analyze_fn)
        entries[entry["key"]] = entry

    st.session_state["gmail_results"] = entries
    st.session_state["gmail_skipped"] = skipped
    st.session_state["gmail_count"] = n
    st.session_state["gmail_fetch_error"] = None
    st.session_state["gmail_loaded"] = True


def _clear_gmail_session() -> None:
    for key in [k for k in st.session_state if k.startswith("gmail_")]:
        st.session_state.pop(key, None)


def _fetch_error_message(code: str) -> str:
    if code == "auth_expired":
        return "Session expired, reconnect"
    if code == "timeout":
        return "The Gmail request timed out. Please try again."
    if code == "unavailable":
        return "Gmail is unavailable right now. Please try again."
    return "Could not load the Gmail inbox. Please try again."


def _ensure_fetch(creds, analyze_fn) -> None:
    if st.session_state.get("gmail_loaded"):
        return
    if st.session_state.get("gmail_fetch_error"):
        return

    target = int(st.session_state.get("gmail_count") or DEFAULT_FETCH)
    try:
        _fetch_and_store(creds, target, analyze_fn)
    except AuthExpired:
        st.session_state["gmail_loaded"] = False
        st.session_state["gmail_fetch_error"] = "auth_expired"
    except FetchTimeout:
        st.session_state["gmail_loaded"] = True
        st.session_state["gmail_fetch_error"] = "timeout"
    except GmailUnavailable:
        st.session_state["gmail_loaded"] = True
        st.session_state["gmail_fetch_error"] = "unavailable"
    except Exception:
        st.session_state["gmail_loaded"] = True
        st.session_state["gmail_fetch_error"] = "error"


def _render_fetch_error() -> None:
    code = st.session_state.get("gmail_fetch_error")
    st.error(_fetch_error_message(code or "error"))

    if code == "auth_expired":
        if st.button("Reconnect", key="gmail_reconnect"):
            _clear_gmail_session()
            st.rerun()
        return

    if st.button("Retry", key="gmail_retry"):
        st.session_state["gmail_loaded"] = False
        st.session_state["gmail_fetch_error"] = None
        st.rerun()


def _render_not_connected() -> None:
    st.text(
        "Gmail is not connected. This is read-only access: nothing is stored, "
        "and tokens live only in this session."
    )

    url = st.session_state.get("gmail_login_url")
    if not url:
        try:
            url = auth.start_login()
        except Exception:
            st.error("Could not start the Google sign-in. Please try again.")
            return
        st.session_state["gmail_login_url"] = url

    st.link_button("Connect Gmail", url)


def _render_entries(entries: dict, skipped) -> None:
    if skipped:
        counts = Counter(item.reason for item in skipped)
        detail = "; ".join(
            f"{str(reason)[:MAX_REASON_CHARS]}: {count}"
            for reason, count in counts.most_common()
        )
        st.text(f"Skipped messages: {len(skipped)} ({detail})")

    if not entries:
        st.text("No messages could be displayed.")
        return

    inspect_cache = st.session_state.setdefault("gmail_inspect", {})

    for position, entry in enumerate(entries.values(), start=1):
        flag = entry["flag"]
        result = entry["result"]
        title = (
            f"Message {position} · Score "
            f"{int(result.get('risk_score', 0))}/100 · {flag.state}"
        )
        with st.expander(title, expanded=False):
            safe_view.render_summary(entry)

            if st.button("Inspect", key=f"gmail_inspect_{entry['key']}"):
                try:
                    inspect_cache[entry["key"]] = llm_guard.explain_email(
                        entry["result"], entry["view"]
                    )
                except Exception:
                    inspect_cache[entry["key"]] = None

            cached = inspect_cache.get(entry["key"])
            if cached is not None:
                safe_view.render_inspection(entry, cached)
            elif entry["key"] in inspect_cache:
                st.error(
                    "Could not generate an explanation. "
                    "Rule-based indicators are shown above."
                )


def _render_connected(creds, analyze_fn) -> None:
    try:
        masked = auth.connected_account(creds)
    except Exception:
        st.error("Could not read the connected account. Please try reconnecting.")
        if st.button("Reconnect", key="gmail_reconnect_account"):
            _clear_gmail_session()
            st.rerun()
        return

    st.text(f"Connected account: {masked or '(unknown)'}")

    if st.button("Disconnect", key="gmail_disconnect"):
        try:
            auth.revoke_and_clear()
        except Exception:
            st.error("Could not confirm token revocation. The session was cleared.")
        _clear_gmail_session()
        st.rerun()

    _ensure_fetch(creds, analyze_fn)

    if st.session_state.get("gmail_fetch_error"):
        _render_fetch_error()
        return

    entries = st.session_state.get("gmail_results") or {}
    skipped = st.session_state.get("gmail_skipped") or []
    count = int(st.session_state.get("gmail_count") or 0)

    if not entries and not skipped:
        st.text("No messages in the INBOX.")
        return

    _render_entries(entries, skipped)

    if count < MAX_FETCH and (entries or skipped):
        if st.button("Load more", key="gmail_load_more"):
            try:
                _fetch_and_store(creds, MAX_FETCH, analyze_fn)
            except AuthExpired:
                st.session_state["gmail_loaded"] = False
                st.session_state["gmail_fetch_error"] = "auth_expired"
            except FetchTimeout:
                st.session_state["gmail_loaded"] = True
                st.session_state["gmail_fetch_error"] = "timeout"
            except GmailUnavailable:
                st.session_state["gmail_loaded"] = True
                st.session_state["gmail_fetch_error"] = "unavailable"
            except Exception:
                st.session_state["gmail_loaded"] = True
                st.session_state["gmail_fetch_error"] = "error"
            st.rerun()


def render_inbox_tab(analyze_fn) -> None:
    st.info(BANNER)

    if "code" in st.query_params and "state" in st.query_params:
        authorized = auth.handle_callback()
        if not authorized:
            st.session_state.pop("gmail_login_url", None)
            st.error("Gmail sign-in could not be completed. Please try connecting again.")

    creds = auth.current_creds()
    if creds is None:
        _render_not_connected()
        return

    _render_connected(creds, analyze_fn)