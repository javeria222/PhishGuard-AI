"""Dev-only Gmail inbox seeder for the PhishGuard test account.

Never imported by the app and never deployed. It signs in with a Desktop
OAuth client, verifies the signed-in address against the address typed by the
operator, then inserts every .eml fixture into INBOX as unread.

The Gmail API scope is exactly gmail.insert. The additional openid/email
scopes are used only to read the signed-in address from the ID token; Gmail's
getProfile endpoint does not accept gmail.insert.

Credentials stay in memory. Nothing is written to disk and no token or client
secret is printed.
"""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path

from google.auth.exceptions import GoogleAuthError
from google.auth.transport.requests import Request
from google.oauth2 import id_token as oauth2_id_token
from googleapiclient.discovery import build
from googleapiclient.errors import HttpError
from google_auth_oauthlib.flow import InstalledAppFlow

ROOT = Path(__file__).resolve().parents[1]
CLIENT_SECRET_FILE = ROOT / "client_secret_seed.json"
FIXTURES_DIR = ROOT / "fixtures" / "emails"

GMAIL_INSERT_SCOPE = "https://www.googleapis.com/auth/gmail.insert"
OPENID_SCOPE = "openid"
EMAIL_SCOPE = "https://www.googleapis.com/auth/userinfo.email"
SCOPES = [GMAIL_INSERT_SCOPE, OPENID_SCOPE, EMAIL_SCOPE]


def _fixture_files() -> list[Path]:
    if not FIXTURES_DIR.is_dir():
        return []
    return sorted(FIXTURES_DIR.glob("*.eml"))


def _read_expected_address() -> str | None:
    while True:
        try:
            typed = input("Test Gmail address: ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return None
        if typed:
            return typed
        print("Enter the test Gmail address.")


def _build_flow() -> InstalledAppFlow | None:
    if not CLIENT_SECRET_FILE.is_file():
        print(f"Missing OAuth client file: {CLIENT_SECRET_FILE}")
        print("Place the Desktop OAuth client JSON there and retry. Do not commit it.")
        return None
    try:
        return InstalledAppFlow.from_client_secrets_file(
            str(CLIENT_SECRET_FILE), scopes=SCOPES
        )
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"Could not load the OAuth client file: {type(exc).__name__}")
        return None


def _sign_in(flow: InstalledAppFlow):
    os.environ["OAUTHLIB_INSECURE_TRANSPORT"] = "1"
    try:
        return flow.run_local_server(
            port=0,
            open_browser=True,
            access_type="online",
            prompt="select_account",
            include_granted_scopes="false",
            authorization_prompt_message=(
                "Visit this URL to authorize the test inbox seeder:\n{url}\n"
            ),
            success_message="Authorization complete. You may close this window.",
        )
    except (Exception, KeyboardInterrupt) as exc:
        print(f"Sign-in failed or was cancelled: {type(exc).__name__}: {exc}")
        return None


def _granted_account(creds, client_id: str) -> str | None:
    granted = set(creds.scopes or [])
    if granted != {GMAIL_INSERT_SCOPE, OPENID_SCOPE, EMAIL_SCOPE}:
        print("Aborting: granted scopes are not exactly gmail.insert, openid and email.")
        return None

    raw_id_token = creds.id_token
    if not raw_id_token:
        print("Aborting: sign-in did not return an ID token.")
        return None

    try:
        payload = oauth2_id_token.verify_oauth2_token(
            raw_id_token, Request(), client_id
        )
    except (GoogleAuthError, ValueError):
        print("Aborting: could not verify the sign-in ID token.")
        return None

    email = (payload.get("email") or "").strip().lower()
    if not email:
        print("Aborting: sign-in did not include an email address.")
        return None
    if payload.get("email_verified") is not True:
        print("Aborting: signed-in email is not verified.")
        return None
    return email


def _insert_fixtures(service, files: list[Path]) -> tuple[int, int, int]:
    attempted = len(files)
    inserted = 0
    verified = 0

    for path in files:
        try:
            raw_b64 = base64.urlsafe_b64encode(path.read_bytes()).decode("ascii")
            raw_b64 = raw_b64.rstrip("=")
            result = (
                service.users()
                .messages()
                .insert(
                    userId="me",
                    body={"raw": raw_b64, "labelIds": ["INBOX", "UNREAD"]},
                )
                .execute()
            )
        except HttpError as exc:
            status = getattr(exc, "status_code", None) or getattr(
                getattr(exc, "resp", None), "status", None
            )
            if status in (401, 403, 429) or (status or 0) >= 500:
                return attempted, inserted, verified
            continue
        except Exception:
            continue

        inserted += 1
        labels = set(result.get("labelIds") or [])
        if {"INBOX", "UNREAD"} <= labels:
            verified += 1

    return attempted, inserted, verified


def main() -> int:
    expected = _read_expected_address()
    if expected is None:
        return 1

    files = _fixture_files()
    if not files:
        print(f"No .eml files found in {FIXTURES_DIR}")
        return 1

    flow = _build_flow()
    if flow is None:
        return 1

    client_id = (flow.client_config or {}).get("client_id")
    if not client_id:
        print("Aborting: OAuth client ID is unavailable.")
        return 1

    creds = _sign_in(flow)
    if creds is None:
        return 1

    signed_in = _granted_account(creds, client_id)
    if signed_in is None:
        return 1

    if signed_in != expected.strip().lower():
        print("Aborting: the signed-in account does not match the test address.")
        return 1

    try:
        service = build("gmail", "v1", credentials=creds, cache_discovery=False)
        attempted, inserted, verified = _insert_fixtures(service, files)
    except Exception as exc:
        print(f"Gmail setup failed: {type(exc).__name__}")
        return 1

    print(f"Fixtures: {attempted}")
    print(f"Inserted: {inserted}")
    print(f"Unread: {verified}")
    print(f"Failed: {attempted - verified}")
    return 0 if verified == attempted else 1


if __name__ == "__main__":
    raise SystemExit(main())