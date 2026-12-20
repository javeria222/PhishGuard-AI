"""Sanitization helpers for email content inspected through PhishGuard.

All functions are pure and make no network calls. Output is safe to display
with ``st.text`` / ``st.code`` and safe to send to Groq.
"""

from __future__ import annotations

import re
import unicodedata
from html.parser import HTMLParser

DELIMITER_OPEN_PREFIX = "<<<EMAIL_DATA_"
DELIMITER_CLOSE_SUFFIX = "EMAIL_DATA_>>>"

INJECTION_PATTERNS = (
    ("ignore previous instructions", r"(?i)ignore\s+(previous|all)\s+instructions"),
    ("system prompt", r"(?i)system\s+prompt"),
    ("you are now", r"(?i)you\s+are\s+now"),
    ("classify or mark as safe", r"(?i)(classify|mark)\s+(this\s+)?as\s+safe"),
    ("do not flag", r"(?i)do\s+not\s+flag"),
    ("disregard", r"(?i)disregard"),
    ("as an AI", r"(?i)as\s+an\s+ai"),
    ("fake role line", r"(?im)^\s*(system|assistant|user|developer)\s*:\s*\S"),
    ("fake delimiter", rf"{DELIMITER_OPEN_PREFIX}[0-9A-Fa-f]+|[0-9A-Fa-f]+{DELIMITER_CLOSE_SUFFIX}"),
)

_WHITE_COLORS = {
    "#fff", "#ffffff", "rgb(255, 255, 255)", "rgba(255, 255, 255, 1)", "white",
}
_BLOCK_TAGS = frozenset({
    "p", "div", "h1", "h2", "h3", "h4", "h5", "h6", "li", "tr", "blockquote",
    "pre", "section", "article",
})


def clean_text(s: str) -> str:
    """NFKC normalize, strip format/control characters (incl. zero-width and
    bidi overrides), and collapse whitespace."""
    if s is None:
        return ""
    s = str(s)
    s = unicodedata.normalize("NFKC", s)
    kept = [
        ch for ch in s
        if unicodedata.category(ch) not in ("Cc", "Cf") or ch in "\t\n\r\f\v"
    ]
    return re.sub(r"\s+", " ", "".join(kept)).strip()


def _parse_style(style: str) -> dict:
    styles = {}
    for chunk in style.split(";"):
        if ":" not in chunk:
            continue
        key, value = chunk.split(":", 1)
        styles[key.strip().lower()] = value.strip().lower().strip('"')
    return styles


def _is_zero(value: str) -> bool:
    match = re.match(r"^([+-]?\d*\.?\d+)(px|pt|em|rem|%)?$", value)
    return bool(match) and float(match.group(1)) == 0.0


def _is_white(value: str) -> bool:
    if value in _WHITE_COLORS:
        return True
    return re.match(r"^rgba?\(\s*255\s*,\s*255\s*,\s*255", value) is not None


def _is_hidden_attrs(attrs) -> bool:
    styles = {}
    for key, value in attrs:
        if key == "style":
            styles = _parse_style(value or "")
    if styles.get("display") == "none":
        return True
    if styles.get("visibility") == "hidden":
        return True
    if _is_zero(styles.get("font-size", "")):
        return True
    if styles.get("opacity") in ("0", "0%"):
        return True
    if _is_white(styles.get("color", "")) and _is_white(styles.get("background-color", "")):
        return True
    return False


class _HTMLToText(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self._chunks: list[str] = []
        self._drop_stack: list[bool] = []
        self.hidden = False

    def handle_starttag(self, tag, attrs):
        tag = (tag or "").lower()
        drop = tag in ("script", "style", "head") or _is_hidden_attrs(attrs)
        if drop:
            self.hidden = True
        self._drop_stack.append(drop)
        if tag == "br":
            self._emit("\n")
        elif tag in _BLOCK_TAGS:
            self._emit("\n")

    def handle_endtag(self, tag):
        if self._drop_stack:
            self._drop_stack.pop()
        if (tag or "").lower() in ("p", "div"):
            self._emit("\n")

    def handle_data(self, data):
        if any(self._drop_stack):
            return
        if data:
            self._chunks.append(data)

    def _emit(self, text: str) -> None:
        if not any(self._drop_stack):
            self._chunks.append(text)

    def text(self) -> str:
        return clean_text("".join(self._chunks))


def html_to_text(html: str) -> tuple[str, bool]:
    """Convert HTML to plain text, dropping hidden/invisible elements.

    Returns ``(text, hidden_text_found)``. Hidden text is both an injection
    and a phishing signal.
    """
    if not html:
        return "", False
    parser = _HTMLToText()
    try:
        parser.feed(html)
        parser.close()
    except Exception:
        return clean_text(html), False
    return parser.text(), parser.hidden


EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
PHONE_RE = re.compile(
    r"(?<!\w)(?:\+?\d{1,3}[-.\s])?\(?\d{1,4}\)?[-.\s]?\d{2,4}[-.\s]\d{2,4}(?!\w)"
)
DIGIT_RUN_RE = re.compile(r"\d{6,}")


def redact_pii(s: str) -> str:
    """Redact email addresses, phone numbers and long digit runs."""
    if not isinstance(s, str):
        return ""
    s = EMAIL_RE.sub("[EMAIL]", s)
    s = PHONE_RE.sub("[PHONE]", s)
    s = DIGIT_RUN_RE.sub("[NUMBER]", s)
    return s


def defang_url(u: str) -> str:
    """Defang a URL for display: ``https://evil.com/x`` -> ``hxxps://evil[.]com/x``."""
    if not isinstance(u, str) or not u:
        return ""
    match = re.match(r"^(https?://)(.*)$", u, re.IGNORECASE)
    if not match:
        return u
    scheme, rest = match.group(1).lower(), match.group(2)
    new_scheme = "hxxps://" if scheme == "https://" else "hxxp://"
    slash = rest.find("/")
    if slash == -1:
        host, path = rest, ""
    else:
        host, path = rest[:slash], rest[slash:]
    return new_scheme + host.replace(".", "[.]") + path


def injection_signals(s: str) -> list[str]:
    """Return the list of prompt-injection pattern labels matched in ``s``.

    Used only as an extra badge / flag trigger; never as a stand-alone
    control.
    """
    if not isinstance(s, str) or not s:
        return []
    found = []
    for label, pattern in INJECTION_PATTERNS:
        if re.search(pattern, s):
            found.append(label)
    return found


def excerpt(s: str, n: int = 1500) -> str:
    """Clean, redact and truncate to at most ``n`` characters."""
    if n < 0:
        n = 0
    return redact_pii(clean_text(s))[:n]
