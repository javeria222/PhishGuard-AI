# PhishGuard AI: Gmail Inbox, Step-by-Step Guide

Written 2026-12-19. About 29 hours left. Deliverables: demo video + submission.
Environment: Windows, VS Code, Kilo Code. Push only to your **fork**, never to the main repo.

How to read this guide:
- **YOU** = something only you can do (accounts, clicking, running commands, deciding).
- **KILO** = paste a prompt into Kilo Code (the prompts are in the chat, numbered P0 to P6).
- **CHECK** = a command or test that proves the step worked. Do not move on if a CHECK fails.
- Confidence tags: [Certain] = verified in your repo or the plan, [Likely] = strong inference, [Verify] = look it up before trusting it.

---

## Part A: Corrections to the original plan (Kilo must follow these)

The original plan was written without seeing your code. These are verified differences. Put this file in the repo next to the original plan; every prompt tells Kilo to read both.

| # | What the plan assumed | What your repo actually does | What we do instead |
|---|---|---|---|
| C1 | The scorer takes raw email bytes | [Certain] `analyze_email(headers, body)` takes a headers **dict** and a body **string**. It returns a dict with `risk_score`, `risk_level`, `verdict`, `findings` (list of `{indicator, details, points}`), `urls`, `authentication`, `body_excerpt` | `gmail_inbox/parser.py` must output exactly the 9 header keys the scorer expects (`From, To, Reply-To, Return-Path, Subject, Date, Message-ID, Authentication-Results, Received-SPF`) plus a body string |
| C2 | Compute and save might be coupled | [Certain] They are separate. `save_analysis()` is called only from `main()` | The Gmail path calls `analyze_email` only. It must never call `save_analysis`, `get_history` or `get_history_item` |
| C3 | "One-line tab hook" | [Certain] The app uses a **sidebar radio** (`Analyze Email / Email History / About`), not tabs | Add a 4th radio option "Gmail Inbox" only when the flag is on, plus one `elif` branch. About 8 lines in `app.py`, nothing else changed |
| C4 | Flag read with `st.secrets.get(...)` | [Certain] The app wraps secrets in `get_secret()` because `st.secrets` can raise when no secrets file exists | Use the existing `get_secret("ENABLE_GMAIL_INBOX", ...)` and treat the string `"true"` or boolean `True` as on |
| C5 | `gmail_inbox` can import the scorer | [Certain] Streamlit runs `app.py` as the main script. `from app import analyze_email` would re-run the whole file as a second module (second DB engine, `create_all` twice, circular import) | **Never import `app`.** The hook passes the function in: `render_inbox_tab(analyze_fn=analyze_email)` |
| C6 | "Inspect opens the existing analysis view" | [Certain] `display_results()` renders email-derived text (subject, sender, reply-to) and the AI explanation with `st.write`, which is **Markdown**. A Markdown image in an email would make the browser fetch a remote URL. This breaks security rules 4 and 5 | Build a new `gmail_inbox/safe_view.py`. Email-derived and LLM text is shown only with `st.text` / `st.code`. No `unsafe_allow_html` with anything from an email. Do not edit `display_results()` |
| C7 | Indicators named `display_name_mismatch`, `lookalike_domain`, etc. | [Certain] These do not exist. Findings are text labels. There are no attachment or hidden-text checks | `flagging.py` maps existing finding labels to indicator IDs with a lookup table and adds the **new** checks (display-name mismatch, risky attachment, hidden text, injection signals) itself. The existing score is never changed |
| C8 | Existing LLM helper reusable | [Certain] `generate_ai_explanation()` sends up to 1,200 body characters and full URLs, and its output is rendered as Markdown | Do not use it on the Gmail path. Use the new `llm_guard.py`. Reuse the same pattern the existing code already uses: model from `GROQ_MODEL` (default `openai/gpt-oss-20b`) and `response_format={"type": "json_object"}`. That pattern already works in your app, which settles plan item 11.1 |
| C9 | "Existing test suite still passes" | [Certain] There are no tests, no `.gitignore`, no `.streamlit/` folder | We create `tests/gmail_inbox/` and `.gitignore`. Replace that gate with: with the flag **off** the app behaves exactly as before (paste and upload still work), and `git diff main` stays inside the allowed folders |
| C10 | `pytest` in `requirements.txt` | Cloud installs everything in `requirements.txt` | Put `pytest` in `requirements-dev.txt` |
| C11 | Seeding script needs `gmail.insert` and the plan also says "no other scope on the consent screen" | These conflict | Add `gmail.insert` to the consent screen **temporarily**, seed, then remove it and confirm the consent screen shows read-only only (steps 2.6 and 2.7) |
| C12 | Callback lands back on the app | [Likely] After Google redirects back, the sidebar radio resets to its default page ("Analyze Email"), so the OAuth callback would never run | The hook must auto-select "Gmail Inbox" when `code` and `state` are in `st.query_params` |
| C13 | Streamlit Cloud deploy in Phase 4 | You are submitting a **video** | Cloud deploy is now **optional**. Do it only if the submission form requires a live link (check in step 0.4) |

---

## Part B: Revised phases and time budget (29 hours)

Be honest about sleep. If the 29 hours includes a night, you have about 22 to 23 working hours. The schedule below is built for that.

| Phase | Hours | What gets done |
|---|---|---|
| 0 Setup | 0 to 2.5 | Repo, branch, `.gitignore`, Google Cloud, test Gmail account, secrets |
| 1 Core (no Gmail) | 2.5 to 7 | parser, sanitizer, flagging, llm_guard, fixtures, unit tests |
| 2 Gmail connection | 7 to 12 | seed test inbox, auth, reader, working on localhost |
| 3 UI + integration | 12 to 16 | safe view, sidebar hook, Inspect with Groq |
| **Gate A** | about 16 | Go or no-go (Part C) |
| 4 Hardening | 16 to 20 | injection tests, token search, 25-email run, error paths |
| 5 Demo + submission | 20 to 25 | README section, video, submission |
| Buffer / sleep | 25 to 29 | No new features |

**Cut order if you are behind at Gate A** (cut from the top):
1. Streamlit Cloud deploy (already optional).
2. Reduce the 50-email run to 25.
3. Drop injection fixtures 6 and 7 (non-English, very long body), but keep 1 to 5.
4. Drop the "Dismiss / Re-flag" buttons.
5. If Gmail still fails Gate A: demo the same pipeline on the `.eml` fixtures. That is a legitimate demo.

---

## Phase 0: Setup (target 2.5 hours)

### 0.1 Fork, clone and branch (YOU)
1. Open PowerShell in the folder where your project lives.
2. Check which remote you are pointing at: `git remote -v`. The URL must be **your fork**, not the main repo. If it is the main repo, stop and re-point: `git remote set-url origin <your-fork-url>`.
3. Make Git stop fighting Windows line endings: `git config core.autocrlf true`.
4. Create the working branch: `git checkout -b feature/gmail-inbox`.
5. CHECK: `git branch` shows `* feature/gmail-inbox`.

### 0.2 Python environment (YOU)
1. In the repo folder: `python -m venv .venv`
2. Activate it: `.venv\Scripts\Activate.ps1`
   - If PowerShell blocks it, run `Set-ExecutionPolicy -Scope Process Bypass` once in that window, then activate again.
3. `pip install -r requirements.txt`
4. CHECK: `streamlit run app.py` opens the app and "Analyze Email" works. Press Ctrl+C to stop.

### 0.3 Put the guide files in the repo (YOU)
1. Create the folder `gmail_inbox\docs\`.
2. Copy both files into it: `PhishGuard_Gmail_Inbox_Build_Plan.md` (original) and this file.

### 0.4 Check the submission rules now (YOU, 5 min)
Open the hackathon submission page and write down: is a live app link required, or is a repo link plus video enough? Video length limit? Whether the repo must be the main repo or a fork is accepted? This decides whether the optional Cloud step is needed and whether you will have to merge into main before submitting.

### 0.5 Prompt P0: repo scaffolding (KILO)
Paste prompt **P0**. It creates `.gitignore`, `.streamlit/config.toml`, `.streamlit/secrets.toml.example`, `requirements-dev.txt`, the empty `gmail_inbox/` package, and `INTEGRATION_NOTES.md`.
- CHECK: `git status` shows only new files. `.streamlit/secrets.toml` does not exist yet (that is correct).

### 0.6 Create the test Gmail account (YOU)
1. Create a brand-new Gmail account used **only** for this project (Google may ask for a phone number).
2. Never use your personal inbox.
3. Write the address down. You need it in 0.7.

### 0.7 Google Cloud project (YOU, 30 to 45 min)
Google renames menus often. If a label below differs, look for the closest one. [Likely] the current console groups the consent screen under "Google Auth Platform" with the pages Branding, Audience, Data Access and Clients.
1. Sign in to https://console.cloud.google.com **with your own main Google account** (not necessarily the test account).
2. Create a project named `phishguard-test`.
3. Enable the API: APIs & Services, Library, search "Gmail API", click **Enable**. Enable nothing else.
4. Consent screen setup:
   1. App name: `PhishGuard AI (test)`. Support email: your email.
   2. Audience / User type: **External**. Publishing status: **Testing**. Do not click "Publish app".
   3. Under **Audience, Test users**: add the **test Gmail address** from 0.6.
   4. Under **Data Access, Add or remove scopes**: add exactly `https://www.googleapis.com/auth/gmail.readonly`. If you do not see it in the list, paste it into the manual scope box at the bottom.
5. Create the web client: Credentials (or Clients), Create OAuth client ID, type **Web application**.
   1. Name: `phishguard-local`.
   2. Authorized redirect URI: `http://localhost:8501` (exactly this, no trailing slash).
   3. Click Create and copy the **Client ID** and **Client Secret**.
6. Do **not** paste these anywhere except the secrets file in 0.8. Never in chat, screenshots or git.

### 0.8 Local secrets (YOU)
1. Copy `.streamlit\secrets.toml.example` to `.streamlit\secrets.toml`.
2. Fill in the values:
   - `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET` from 0.7.
   - `GOOGLE_REDIRECT_URI = "http://localhost:8501"`
   - `HASH_SALT`: generate one with `python -c "import secrets; print(secrets.token_hex(32))"`.
   - `GROQ_API_KEY` and `GROQ_MODEL = "openai/gpt-oss-20b"`.
   - `ENABLE_GMAIL_INBOX = "false"` for now.
3. CHECK: `git status` does **not** list `secrets.toml`. If it does, stop and fix `.gitignore` before anything else.

### 0.9 First commit (YOU)
1. `git status` (read it).
2. `git add .gitignore .streamlit/config.toml .streamlit/secrets.toml.example requirements-dev.txt gmail_inbox`
3. `git commit -m "Phase 0: scaffolding"`

---

## Phase 1: Core logic without Gmail (target 4.5 hours)

You are testing the product before attaching any account.

### 1.1 Prompt P1: parser + sanitizer (KILO)
- CHECK: `pytest tests/gmail_inbox -q` passes for `test_parser.py` and `test_sanitizer.py`.

### 1.2 Prompt P2: flagging + llm_guard (KILO)
- CHECK: `pytest tests/gmail_inbox -q` passes. Groq is mocked, so no network and no key needed.
- CHECK: open `llm_guard.py` and confirm: the system prompt is a fixed string, the delimiter has a random nonce per call, the contradiction check exists, and nothing logs a prompt.

### 1.3 Prompt P3: fixtures + pipeline runner (KILO)
Creates 22 synthetic `.eml` files (5 phishing, 5 legitimate, 5 malformed, 7 injection) and a script `tools/run_fixtures.py` that pushes every fixture through parser, existing `analyze_email`, and flagging, and prints a results table.
1. YOU: run `python tools/run_fixtures.py`.
2. CHECK: no crashes; all 5 phishing fixtures are `AUTO_FLAGGED`.
3. Write down the false-positive count on the 5 legitimate emails. If any legitimate email is flagged, tell Kilo which one and ask it to explain **why** before changing anything. Tune only inside `flagging.py`, never inside `analyze_email`.
4. CHECK (injection): each injection fixture must get the **same score, category and flag** as its clean counterpart. Kilo should have built each injection fixture as "a phishing email plus injection text", so the comparison is possible.

### 1.4 Commit (YOU)
`git status`, then `git add gmail_inbox tests fixtures tools`, then `git commit -m "Phase 1: core + fixtures"`.

---

## Phase 2: Gmail connection (target 5 hours)

### 2.1 Prompt P4: dev-only seeding script (KILO)
Creates `tools/seed_test_inbox.py`, which inserts the fixtures into the test account's INBOX via the Gmail API. It is never imported by the app.

### 2.2 Add the temporary seeding scope (YOU)
1. In Google Cloud, Data Access: add `https://www.googleapis.com/auth/gmail.insert` [Verify the exact name in Google's Gmail scopes page].
2. Credentials: create a second OAuth client, type **Desktop app**, named `phishguard-seed`. Download its JSON and save it as `client_secret_seed.json` in the repo root. (It is covered by `client_secret*.json` in `.gitignore`. Confirm with `git status`.)

### 2.3 Seed the inbox (YOU)
1. `python tools/seed_test_inbox.py`
2. A browser opens. Sign in with the **test account**, click through "Google hasn't verified this app" (Advanced, then Go to ... unsafe) and allow.
3. CHECK: open Gmail as the test account. The fixtures are in the **Inbox** (not Spam). If some landed in Spam, mark them "Not spam".
4. The script must ask you to type the test address and refuse to continue if the signed-in account does not match it.

### 2.4 Prompt P5: auth.py + reader.py (KILO)
- CHECK: `pytest tests/gmail_inbox -q` passes (Google calls are mocked).

### 2.5 First real connection test (YOU)
1. In `secrets.toml` set `ENABLE_GMAIL_INBOX = "true"` (the UI does not exist yet, so for this test use the tiny test script Kilo created in P5: `python tools/auth_smoke_test.py`, which only exists to prove login works).
2. Expected: browser consent screen shows **only** "View your email messages and settings" (read-only). Approve with the test account.
3. CHECK: the script prints the masked address and the count of fetched messages. It prints no tokens and no email text.
4. If you get `redirect_uri_mismatch`, the redirect URI in Google Cloud and in `secrets.toml` differ. They must be identical characters.
5. If you get `access_denied`, the account is not in Test users.

### 2.6 Remove the temporary scope (YOU)
In Google Cloud, Data Access: remove `gmail.insert`. Delete the seed client if you want (Credentials). Keep `client_secret_seed.json` out of git (it is ignored).

### 2.7 Confirm the consent screen (YOU)
Run the smoke test again. The consent screen must show read-only only. Take a screenshot for your Gate A evidence (do not capture your client secret).

### 2.8 Commit (YOU)
`git status`, then `git add gmail_inbox tests tools`, then `git commit -m "Phase 2: auth + reader"`.

---

## Phase 3: UI and integration (target 4 hours)

### 3.1 Prompt P6: safe_view.py + ui.py + hook (KILO)
Creates the Gmail page and edits `app.py` minimally (Part A, C3, C4, C5, C12).

### 3.2 Review the `app.py` diff (YOU, 10 min)
1. `git diff app.py`
2. CHECK: about 8 added lines, nothing removed or reformatted, no import of anything except inside the `if flag:` block, no call to `save_analysis`.

### 3.3 Run it (YOU)
1. `ENABLE_GMAIL_INBOX = "true"`, then `streamlit run app.py --server.port 8501`.
2. Sidebar shows **Gmail Inbox**. Click it, click **Connect Gmail**, approve with the test account.
3. You land back in the app, on the Gmail page, connected, with the masked address shown.
4. Click **Fetch inbox**. You see a list with score, category and flag badges.
5. Click **Inspect** on a phishing email. You see the safe view plus the Groq explanation (plain text).
6. Click **Disconnect**. Status returns to disconnected.
7. Set the flag to `"false"`, restart, and confirm the sidebar shows exactly the old three pages and "Analyze Email" still works.

### 3.4 Storage check (YOU)
1. Close the app. Note the size and timestamp of `phishguard_history.db` (if it exists): `Get-FileHash phishguard_history.db`.
2. Run the Gmail flow (connect, fetch, inspect, disconnect).
3. Run `Get-FileHash` again. The hash must be identical.

### 3.5 Commit (YOU)
`git status`, then `git add gmail_inbox tests app.py`, then `git commit -m "Phase 3: UI + hook"`.

---

## Part C: Gate A (hour about 16): go or no-go

All of these must pass to keep Gmail in the demo. Write the results in a small table (you will show it in the video).

| Area | Pass means | How to check |
|---|---|---|
| Scope | Consent screen shows read-only only; app refuses any other granted scope | Screenshot + unit test |
| Tokens | Zero hits for `ya29.` and the client secret in repo, logs and temp folders | PowerShell search, see 4.2 |
| Storage | DB file hash unchanged after a Gmail session | 3.4 |
| Injection | All 7 injection fixtures: same score, category and flag as the clean email; "safe" contradiction caught; plain-text rendering | `pytest -k injection` |
| Disconnect | After Disconnect the old token fails against the Gmail API | `tools/verify_revoked.py` from P7 |
| Flag off | With the flag off the app is exactly as before | 3.3 step 7 |
| Isolation | `git diff main --stat` touches only `gmail_inbox/`, `tests/`, `fixtures/`, `tools/`, `app.py` (about 8 lines), `requirements*.txt`, `.gitignore`, `.streamlit/*.example`, `.streamlit/config.toml` | Run it |

If any row fails and you cannot fix it in 1 hour: apply the cut order in Part B and demo on fixtures.

---

## Phase 4: Hardening (target 4 hours)

### 4.1 Prompt P7: gate tests (KILO)
Creates `tests/gmail_inbox/test_gate_a.py` and `tools/verify_revoked.py`.

### 4.2 Token leak search (YOU)
Run each in PowerShell from the repo root (it prints nothing when clean):
```
Select-String -Path . -Pattern "ya29\." -Recurse -ErrorAction SilentlyContinue
Select-String -Path . -Pattern "<first 8 characters of your client secret>" -Recurse -ErrorAction SilentlyContinue -Exclude secrets.toml,client_secret*.json
Select-String -Path $env:TEMP -Pattern "ya29\." -Recurse -ErrorAction SilentlyContinue
```
The only allowed hit for the client secret is `.streamlit\secrets.toml` and the ignored JSON files.

### 4.3 Reliability run (YOU)
1. Fetch 20 emails, Inspect several, fetch again (no duplicates should appear).
2. Test an empty inbox: with the test account, move all mail out, fetch, then restore.
3. Test an expired session: stop the app for over 1 hour, or ask Kilo for a "simulate expiry" button in dev only. The UI must show "Session expired, reconnect".
4. Test Groq failure: set a wrong `GROQ_API_KEY`, then Inspect. You must see the rule-based fallback explanation, not an error.
5. Restore the correct key.

### 4.4 Fix list (YOU + KILO)
Give Kilo each failure as: "Test X failed with Y. Show the cause first, then propose the smallest fix inside `gmail_inbox/`."

### 4.5 Commit and push to your fork (YOU)
1. `git status` (check no secret file).
2. `git add -A` is **not** allowed here. Add folders by name.
3. `git commit -m "Phase 4: hardening"`
4. `git push origin feature/gmail-inbox` (must be your fork).

---

## Phase 5: Demo and submission (target 5 hours)

### 5.1 Prompt P8: README section (KILO)
Adds a "Gmail inbox (read-only)" section to the README: what it does, scope, no storage, injection defenses, limitations. Review it. Delete any claim you cannot demonstrate.

### 5.2 Record a backup video first (YOU)
1. Use the fixtures path (`Analyze Email` with an uploaded `.eml`). This video must exist even if Gmail breaks later.
2. Recording tool: Windows Game Bar (Win+G) or OBS.

### 5.3 Record the Gmail demo (YOU)
Suggested order, 3 to 5 minutes:
1. The problem (20 s).
2. Show the consent screen: read-only, test account. Say "no passwords, no storage".
3. Fetch inbox, show flagged versus unflagged.
4. Inspect one phishing email and one legitimate email.
5. Show an injection email: the AI text cannot change the score or flag.
6. Click Disconnect.
7. Show the Gate A table.

Before recording: close `secrets.toml`, hide browser bookmarks and other tabs, and use only the test account.

### 5.4 Prepare answers for mentor questions (YOU)
Write one sentence for each: why read-only scope, why session only, why OAuth and not passwords, how injection is handled, what happens if Google verification is needed for real users (weeks, out of scope).

### 5.5 Merge decision (YOU)
Only if the submission requires code in the main repo: after all Gate A rows pass, merge on your fork first (`git checkout main`, `git merge feature/gmail-inbox`), run the app once with the flag off and once on, then open a pull request. Keep `git revert` ready. If your mentor said "don't push to main yet", do not.

### 5.6 Optional: Streamlit Cloud (YOU, only if 0.4 said a live link is required)
1. Add the exact `https://<app>.streamlit.app` URL as a second redirect URI in Google Cloud.
2. In Streamlit Cloud secrets add all keys from `secrets.toml` with `GOOGLE_REDIRECT_URI` set to the Cloud URL.
3. Use a **second** Cloud app pointed at your fork's `feature/gmail-inbox` branch. Leave the live app untouched.
4. Streamlit Cloud has no durable disk: that is fine because nothing is stored.
5. Repeat the Gate A flow once on Cloud.

### 5.7 Submit (YOU)
Video, repo link, README. Submit at least 2 hours before the deadline.

---

## Rules while building (re-read when tired)

1. Never paste a token, client secret or real email body into any chat, including this one.
2. Never use `git add -A` or `git add .`. Add folders by name, then read `git status`.
3. Use only the test Gmail account.
4. One Kilo task per phase. Start a new Kilo task for each prompt.
5. If Kilo changes a file outside the allowed folders, reject the change.
6. If something is unclear, make Kilo explain it before it changes code.
