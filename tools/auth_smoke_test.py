"""Dev-only Gmail auth smoke test.

Usage (local only, test account):
    python tools/auth_smoke_test.py

This script proves OAuth + read-only Gmail fetch works without Streamlit.
It builds the consent URL with the same Flow, state and PKCE logic as
gmail_inbox.auth, opens it in the browser, and runs a one-shot local HTTP
listener on port 8501 that handles only ``/?code=...&state=...``.

It prints the masked connected address, the number of ids listed, the number
fetched, the number skipped, and the skip reasons as counts (for example
"fetch failed: HttpError 403: 10"). It never prints tokens, secrets, raw
email bodies, or full headers. It always exits by itself: after a successful
callback, or after a 120-second timeout with a clear message.
"""

from __future__ import annotations

import os
import secrets
import sys
import threading
import webbrowser
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from gmail_inbox import auth, config, reader
from gmail_inbox.errors import AuthExpired, GmailUnavailable  # noqa: E402

TIMEOUT_SECONDS = 120
FETCH_CAP = 10
LISTEN_PORT = 8501


class _CallbackHandler(BaseHTTPRequestHandler):
    """One-shot local listener. Only the ``/`` path is handled."""

    result: dict | None = None

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path != "/":
            self.send_response(404)
            self.end_headers()
            self.wfile.write(b"Not found")
            return
        self.server.result = parse_qs(parsed.query)  # type: ignore[attr-defined]
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"Login complete. You can close this window.")
        threading.Thread(target=self.server.shutdown, daemon=True).start()  # type: ignore[attr-defined]

    def log_message(self, format, *args):  # silence access logs
        return


def _masked_address(address: str) -> str:
    local, _, domain = address.partition("@")
    if not domain:
        return address[:1] + "***" if address else ""
    keep = local[:1] or "*"
    return f"{keep}***@{domain}"


def main() -> int:
    if not config.CLIENT_ID or not config.CLIENT_SECRET:
        print("Missing GOOGLE_CLIENT_ID / GOOGLE_CLIENT_SECRET configuration.", file=sys.stderr)
        return 2

    redirect_uri = config.get_redirect_uri()
    if redirect_uri.startswith("http://"):
        os.environ["OAUTHLIB_INSECURE_TRANSPORT"] = "1"

    # Same Flow, state and PKCE verifier logic as gmail_inbox.auth.start_login.
    flow = auth._build_flow()
    state = secrets.token_urlsafe(32)
    authorization_url, _ = flow.authorization_url(
        access_type="online",
        include_granted_scopes="false",
        state=state,
        prompt="select_account",
    )
    code_verifier = getattr(flow, "code_verifier", None)
    if not code_verifier:
        code_verifier = secrets.token_urlsafe(64)
        flow.code_verifier = code_verifier

    server = ThreadingHTTPServer(("127.0.0.1", LISTEN_PORT), _CallbackHandler)
    server.result = None  # type: ignore[attr-defined]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        webbrowser.open(authorization_url)

        waited = 0.0
        while waited < TIMEOUT_SECONDS and server.result is None:  # type: ignore[comparison-overlap]
            threading.Event().wait(0.5)
            waited += 0.5
        if server.result is None:
            print(
                f"Timed out after {TIMEOUT_SECONDS} seconds waiting for Google "
                "to redirect back. No code was received.",
                file=sys.stderr,
            )
            return 1
    finally:
        server.shutdown()
        server.server_close()

    query = server.result or {}
    if "error" in query:
        print(f"Google authorization failed: {query.get('error', [''])[0]}", file=sys.stderr)
        return 1
    code_list = query.get("code")
    state_list = query.get("state")
    if not code_list or not state_list:
        print("No authorization code and state returned by Google.", file=sys.stderr)
        return 1
    code = code_list[0]
    returned_state = state_list[0]

    # CSRF check: state must match the one sent to Google.
    if returned_state != state:
        print("State mismatch; possible CSRF. Aborting.", file=sys.stderr)
        return 1

    flow = auth._build_flow(code_verifier=code_verifier)
    try:
        flow.fetch_token(code=code)
    except Exception as exc:  # never print tokens or secrets
        print(f"Token exchange failed ({type(exc).__name__}).", file=sys.stderr)
        return 1

    creds = flow.credentials
    granted = set(getattr(creds, "scopes", None) or [])
    if granted != {config.SCOPE}:
        print("Refused: granted scopes were not exactly gmail.readonly.", file=sys.stderr)
        return 3
    if getattr(creds, "refresh_token", None):
        print("Refused: unexpected refresh token.", file=sys.stderr)
        return 4

    service = reader.build_service(creds)
    profile = service.users().getProfile(userId="me").execute(num_retries=2)
    address = str(profile.get("emailAddress", "")).strip()
    masked = _masked_address(address)

    try:
        messages, skipped = reader.fetch_recent_capped(creds, n=FETCH_CAP)
    except AuthExpired as exc:
        print(f"Gmail unavailable: {exc}", file=sys.stderr)
        return 1
    except GmailUnavailable as exc:
        print(f"Gmail fetch failed: {exc}", file=sys.stderr)
        return 1

    listed = len(messages) + len(skipped)
    reason_counts = Counter(message.reason for message in skipped)

    print(f"Connected account: {masked}")
    print(f"Ids listed: {listed}")
    print(f"Messages fetched: {len(messages)}")
    print(f"Messages skipped: {len(skipped)}")
    for reason, count in reason_counts.most_common():
        print(f"{reason}: {count}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
