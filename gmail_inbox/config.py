"""Configuration constants for the Gmail inbox feature.

Reads secrets via ``get_secret`` so the package works outside a Streamlit
secrets file (falls back to environment variables).
"""

from __future__ import annotations

import os
from pathlib import Path

import streamlit as st

SCOPE = "https://www.googleapis.com/auth/gmail.readonly"
REDIRECT_URI_DEFAULT = "http://localhost:8501"
HTTP_TIMEOUT_SECONDS = 15
MAX_RESULTS_DEFAULT = 10
MAX_RESULTS_LIMIT = 20
MIN_RESULTS = 1
MAX_BYTES = 1_572_864  # 1.5 MB per-message size cap
HIGH_RISK_SCORE = 45
CRITICAL_RISK_SCORE = 70
HASH_SALT = ""
GROQ_API_KEY = ""
GROQ_MODEL = "openai/gpt-oss-20b"
ENABLE_GMAIL_INBOX = False


def get_secret(name: str, default=""):
    """Return the value of ``name`` from ``st.secrets`` or env, else default."""
    try:
        return st.secrets.get(name, default)
    except Exception:
        return os.getenv(name, default)


def get_redirect_uri() -> str:
    """Read GOOGLE_REDIRECT_URI at call time (default http://localhost:8501)."""
    return get_secret("GOOGLE_REDIRECT_URI", REDIRECT_URI_DEFAULT)


CLIENT_ID = get_secret("GOOGLE_CLIENT_ID", "")
CLIENT_SECRET = get_secret("GOOGLE_CLIENT_SECRET", "")