# 🛡️ PhishGuard AI

### Intelligent phishing email detection and analysis, with an optional read-only Gmail inbox

PhishGuard AI is a Streamlit app that inspects suspicious emails, scores them with transparent rule-based checks, and explains the findings in plain language using a Groq-hosted LLM. An optional, feature-flagged **Gmail Inbox** page fetches recent mail from a *test* Gmail account with read-only access, scores and flags each message, and lets you inspect one at a time.

> **Status:** hackathon MVP. Scores are heuristic and advisory. A low score does not prove an email is safe, and a high score does not prove it is malicious.

---

## Features

| Area | What it does |
|---|---|
| Analyze Email | Paste email text or upload an `.eml` file. |
| Header analysis | Sender, Reply-To, and SPF / DKIM / DMARC values read from the supplied headers. |
| URL checks | Extracts URLs and flags shorteners, IP hosts, punycode, `@` in the host, odd length, and similar traits. URLs are never visited. |
| Language checks | Urgency, account threats, credential requests, payment lures, secrecy. |
| Risk score | 0–100 and Low / Medium / High / Critical (High starts at 45, Critical at 70). |
| AI explanation | Groq explains evidence the app has already scored. The model never decides the score. |
| Email History | Saved reports for pasted and uploaded emails (SQLite or PostgreSQL). |
| Gmail Inbox (optional) | Read-only OAuth, session-only, fetch up to 20 INBOX messages, flag, inspect, disconnect. |

## How the Gmail Inbox works

```text
Connect Gmail ──► Google consent (gmail.readonly only) ──► redirect back with ?code&state
      │
      ▼
auth.py      validates state (single use, 10 min), exchanges the code, refuses any scope
             other than gmail.readonly, keeps credentials in st.session_state only
reader.py    lists INBOX, fetches raw messages, skips oversized ones, maps Gmail errors
parser.py    raw bytes ► safe EmailView (attachments: names only, never decoded)
analyze_fn   the existing analyze_email, passed in by app.py (never imported)
flagging.py  AUTO_FLAGGED / UNFLAGGED plus override badges; the score is never changed
Inspect ──► sanitizer.py ► llm_guard.py ► Groq ► validated, plain text only
Disconnect ──► revoke at Google ► wipe every gmail_* session key
```

### Security model

- **Read-only, one scope.** Only `https://www.googleapis.com/auth/gmail.readonly`. If Google grants anything else, the login is rejected and nothing is stored.
- **No passwords, IMAP, or app passwords.**
- **Nothing is persisted.** Tokens use `access_type=online` (no refresh token) and live only in the browser session. Gmail messages are never written to the database or to disk. The Gmail path never calls `save_analysis`, `get_history` or `get_history_item`.
- **Email is untrusted input.** Subject, sender, body, headers and LLM output are shown with `st.text` only. No HTML, no Markdown, no remote images, no links followed.
- **Prompt-injection defenses.** The system prompt is fixed; email data sits between per-call random delimiters; only a sanitized excerpt of at most 1,500 characters is sent, and only when you click **Inspect**. Injection phrases force a flag but cannot lower or change the score. If the AI text contradicts the rule-based result (for example "safe" on a flagged message) it is discarded and a deterministic explanation is shown. Groq 429, timeout, or a missing key also fall back to that explanation.
- **Separate test account only.** Do not connect a personal or real inbox.

### Enabling it

The page is off by default. Turn it on with a secret (the string `"true"` or boolean `true`):

```toml
# .streamlit/secrets.toml   (never commit this file)
ENABLE_GMAIL_INBOX = "true"
GOOGLE_CLIENT_ID = "..."
GOOGLE_CLIENT_SECRET = "..."
GOOGLE_REDIRECT_URI = "http://localhost:8501"
HASH_SALT = "a-long-random-string"
GROQ_API_KEY = "..."
GROQ_MODEL = "openai/gpt-oss-20b"
```

Google Cloud setup in short: create a project, enable only the Gmail API, configure an **External** consent screen in **Testing** mode with the single scope above, add your test Gmail address as a test user, and create a **Web application** OAuth client whose redirect URI is exactly `http://localhost:8501`. Expect the "Google hasn't verified this app" screen; this is normal in Testing mode. The full walkthrough is in [`gmail_inbox/docs/PhishGuard_Gmail_Build_Steps.md`](gmail_inbox/docs/PhishGuard_Gmail_Build_Steps.md), which overrides [`gmail_inbox/docs/PhishGuard_Gmail_Inbox_Build_Plan.md`](gmail_inbox/docs/PhishGuard_Gmail_Inbox_Build_Plan.md) where they differ.

## Getting started

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\Activate.ps1
pip install -r requirements.txt
pip install pytest                 # tests only
streamlit run app.py --server.port 8501
```

With no secrets file the app still runs: the Groq explanation falls back to rule-based text and history uses a local SQLite file (`phishguard_history.db`).

## Configuration

| Key | Purpose | Default |
|---|---|---|
| `GROQ_API_KEY` | Enables AI explanations | none (rule-based fallback) |
| `GROQ_MODEL` | Groq model name | `openai/gpt-oss-20b` |
| `DATABASE_URL` | SQLAlchemy URL for history; `postgres://` and `postgresql://` are normalized for `psycopg` | local SQLite |
| `ENABLE_GMAIL_INBOX` | Show the Gmail Inbox page | off |
| `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GOOGLE_REDIRECT_URI` | OAuth web client | redirect defaults to `http://localhost:8501` |
| `HASH_SALT` | Salt for hashed message keys | empty |

## Repository layout

```text
app.py                      Streamlit app, scorer (analyze_email), history DB
gmail_inbox/                Optional Gmail feature (never imports app.py)
  auth.py  reader.py  parser.py  sanitizer.py  flagging.py
  llm_guard.py  safe_view.py  ui.py  config.py  errors.py
  docs/                     Build plan and step-by-step guide
  INTEGRATION_NOTES.md      Verified notes on how the feature plugs into app.py
fixtures/emails/*.eml       22 synthetic emails: 5 phishing, 5 legitimate,
                            5 malformed, 7 prompt-injection
tests/gmail_inbox/          Unit tests and the Gate A tests
tools/                      Dev-only scripts (never imported by the app)
  run_fixtures.py           Push every fixture through parser, scorer and flagging
  seed_test_inbox.py        Insert fixtures into the test Gmail account
  auth_smoke_test.py        Prove OAuth and read-only fetch work
  llm_smoke_test.py         Try the Groq guard on two synthetic emails
```

## Testing

```bash
python -m pytest -q
```

No network, no real secrets, and no Streamlit server are needed: Gmail, OAuth, the revoke endpoint, Groq and Streamlit are all mocked, and a socket guard fails any test that tries to connect.

`tests/gmail_inbox/test_gate_a.py` encodes the Gate A go / no-go checks:

| Gate A area | What the tests prove |
|---|---|
| Injection | All 7 injection fixtures get the same score, category and flag as their clean counterparts. An injection signal with score 0 never reaches Groq. An AI "safe" claim on a flagged message is replaced by the rule-based text. AI output is stripped to plain text. |
| Tokens | No `ya29.`, `GOCSPX-` or `gsk_` shaped strings in tracked files (obviously fake values allowed only under `tests/`), in a temp folder, in logs, or in output after a full session. Secret files are not tracked. |
| Storage | The Gmail tab path never imports `app` or a database module, never calls the save/history functions, and leaves a temp SQLite file byte-identical. |
| Reliability | Duplicate message ids give one row. Groq 429 and timeout fall back after one retry. An empty inbox shows a message. Malformed MIME and every fixture are handled without a crash. |
| Scope | A wrong-scope login is rejected and nothing is stored in session state. |
| Disconnect | Disconnect calls the revoke endpoint and removes every `gmail_` session key, even if revocation fails. |

Useful commands:

```bash
python tools/run_fixtures.py        # score every fixture and print a table
python -m pytest -q -k injection    # only the injection checks
```

## Known limitations

- **Token revocation needs a fix.** `revoke_and_clear()` in `gmail_inbox/auth.py` passes a dict as the request body, which `httplib2` rejects, so Disconnect clears the session but the revoke request is not actually sent. A documented `xfail` test in `test_gate_a.py` tracks this; remove its marker once the body is sent as a form-encoded string.
- Injection detection uses English patterns. A non-English injection or a Markdown image with no trigger phrase raises no injection badge (the score, flag and plain-text rendering still hold, and both are covered by fixtures).
- The app does not visit URLs, check domain reputation, or scan attachments. SPF, DKIM and DMARC are read from headers, not verified.
- Gmail access works only for Google test users while the consent screen is in Testing mode. Public use would need Google verification for the restricted scope, which takes weeks and is out of scope.
- Email History has no user authentication, so it is shared by everyone using the same deployment. Use synthetic emails for demos.

## Deploying to Streamlit Community Cloud

1. Push the repository to GitHub (never commit `.streamlit/secrets.toml`, `client_secret*.json`, `.env`, or a database file).
2. Create the app from `app.py` on branch `main` (or the feature branch for the Gmail demo).
3. Add the keys above under **Manage app → Settings → Secrets**. For Gmail, set `GOOGLE_REDIRECT_URI` to the exact `https://<app>.streamlit.app` URL and add that URL as an authorized redirect URI in Google Cloud.
4. For durable history, set `DATABASE_URL` to a managed PostgreSQL URL; local SQLite files may not survive restarts.

## Privacy

Use synthetic samples for demos, never real confidential mail. Do not expose API keys, OAuth client secrets, or database credentials in code, screenshots or commits.

---

**PhishGuard AI** — A MVP for safer decisions before you click.