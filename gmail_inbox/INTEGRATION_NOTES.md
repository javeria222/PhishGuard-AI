# Gmail Inbox — Integration Notes (C1–C12)

Source of truth: `gmail_inbox/doc/PhishGuard_Gmail_Build_Steps.md`, Part A. Where Part A
conflicts with `PhishGuard_Gmail_Inbox_Build_Plan.md`, Part A wins.

Verification method: I read `app.py`, `requirements.txt`, and the repository tree statically.
`app.py` was **not imported**, no `.streamlit/secrets.toml` was read or printed, and no Google
credentials or email content were accessed. Line numbers refer to `app.py` at HEAD `0b5233f`
on branch `feature/gmail-inbox`.

Path note: the two guide files live in `gmail_inbox/doc/` (singular), not `gmail_inbox/docs/`
(plural). They were read from `gmail_inbox/doc/`. No duplicate copies were created because this
task limits edits to the files it names.

## Summary

| # | Claim (short) | Result |
|---|---|---|
| C1 | Scorer takes a headers dict and body string; parser must emit 9 header keys + body | Confirmed; scorer returns 12 keys, not only the listed 6 |
| C2 | Compute and save are separate; Gmail path must not save or read history | Confirmed |
| C3 | Sidebar radio, not tabs; add a 4th option plus one `elif` branch | Confirmed; radio has no key (see C12) |
| C4 | Use `get_secret`, not raw `st.secrets`; `"true"`/`True` means on | Confirmed |
| C5 | Never import `app`; pass `analyze_email` into the hook | Confirmed; `main()` is guarded by `__name__` |
| C6 | `display_results()` uses Markdown `st.write`; build `safe_view.py` | Confirmed; findings/URL cards are HTML-escaped |
| C7 | No `display_name_mismatch`/`lookalike_domain`; no attachment or hidden-text checks | Confirmed |
| C8 | Do not reuse `generate_ai_explanation()`; use `llm_guard.py` | Confirmed in code; runtime Groq acceptance not tested here |
| C9 | No tests/.gitignore/.streamlit; replace the gate with flag-off behavior and isolation | Confirmed pre-task; this task adds .gitignore/.streamlit, still no tests |
| C10 | `pytest` belongs in `requirements-dev.txt` | Confirmed |
| C11 | `gmail.insert` is temporary for seeding, then removed; consent stays read-only | Confirmed documentation conflict; no code or Google Cloud work in this task |
| C12 | Radio resets to Analyze Email; hook must auto-select Gmail Inbox | Confirmed; radio has no key, so `app.py` must change too |

## C1 — Scorer input and output

**Claim (steps):** `analyze_email(headers, body)` takes a headers **dict** and a body **string**.
It returns a dict with `risk_score`, `risk_level`, `verdict`, `findings` (list of
`{indicator, details, points}`), `urls`, `authentication`, and `body_excerpt`.
`gmail_inbox/parser.py` must output exactly the 9 header keys the scorer expects plus a body
string: `From, To, Reply-To, Return-Path, Subject, Date, Message-ID,
Authentication-Results, Received-SPF`.

**Verified:** `app.py:330` defines `def analyze_email(headers, body):`. It builds findings at
`:340-396` and returns at `:409-422`. The 9 header keys are used by `parse_eml` at
`app.py:226-232`. The return contains the six listed keys, plus `subject`, `sender`,
`sender_name`, `reply_to`, and `headers`. `body_excerpt` is `body[:1200]` (line 421) and is not
sanitized or redacted.

**Status:** Confirmed, with a nuance: the return has 12 keys, not only the six listed. The
parser contract (9 keys + body string) is correct; do not add or rename header keys unless
`analyze_email` is updated, and do not modify its signature.

**Implication:** `gmail_inbox/parser.py` should return exactly those 9 header keys plus a body
string. The Gmail path passes that pair to `analyze_email` only.

## C2 — Compute and save are separate

**Claim (steps):** Compute and save are separate. `save_analysis()` is called only from
`main()`. The Gmail path calls `analyze_email` only and must never call `save_analysis`,
`get_history`, or `get_history_item`.

**Verified:** `save_analysis` is defined at `app.py:86` and called only at `:712`, inside
`main()`. `get_history` is defined at `:113` and called only at `:764` (Email History).
`get_history_item` is defined at `:123` and called only at `:793` (Email History).
`analyze_email` contains no database, engine, or session calls.

**Status:** Confirmed.

**Implication:** The Gmail path may call `analyze_email` and nothing from the history/save
API. Gmail results stay in `st.session_state`; no DB write is allowed.

## C3 — Sidebar radio, not tabs

**Claim (steps):** The app uses a **sidebar radio** (`Analyze Email / Email History / About`),
not tabs. Add a 4th radio option "Gmail Inbox" only when the flag is on, plus one `elif`
branch. About 8 lines in `app.py`, nothing else changed.

**Verified:** `app.py:589-599` builds the sidebar and calls `st.radio` with exactly
`["Analyze Email", "Email History", "About"]`. Page branches are at `:601` (Analyze Email),
`:747` (Email History), and `:806` (else About). There are no `st.tabs` calls.

**Status:** Confirmed. Nuance: making the 4th option conditional requires building the options
list conditionally (a few lines), and a full `elif` page branch plus the hook is more than 8
lines if the branch renders the page itself; the "about 8 lines" figure fits when the branch
only calls `render_inbox_tab(analyze_fn=analyze_email)`. The radio also has no key, which is
the C12 issue.

**Implication:** With the flag off, keep exactly the three options and the old branches.
With the flag on, add "Gmail Inbox" and one branch that calls the hook. Do not change the
existing pages' behavior.

## C4 — Use `get_secret`, not raw `st.secrets`

**Claim (steps):** The app wraps secrets in `get_secret()` because `st.secrets` can raise when
no secrets file exists. Use the existing `get_secret("ENABLE_GMAIL_INBOX", ...)` and treat the
string `"true"` or boolean `True` as on.

**Verified:** `app.py:31-35` defines `get_secret(name, default="")` with a `try/except`
around `st.secrets.get` and an `os.getenv` fallback. `st.secrets` appears only at `:33`.
`DATABASE_URL`, `GROQ_API_KEY`, and `GROQ_MODEL` use `get_secret` at `:38`, `:430`, and `:431`.

**Status:** Confirmed.

**Implication:** Call `get_secret("ENABLE_GMAIL_INBOX", False)` and normalize explicitly:
on only when the value is boolean `True` or the string case-insensitively equals `"true"`.
Treat `"false"`, boolean `False`, and missing values as off. Do not use raw `st.secrets` in
the Gmail package, because importing it must not require a secrets file.

## C5 — Never import `app`

**Claim (steps):** Streamlit runs `app.py` as the main script. `from app import analyze_email`
would re-run the whole file as a second module (second DB engine, `create_all` twice, circular
import). **Never import `app`.** The hook passes the function in:
`render_inbox_tab(analyze_fn=analyze_email)`.

**Verified:** `app.py:51-56` creates the SQLAlchemy engine at import time and `:83` calls
`Base.metadata.create_all(engine)`. `main()` is guarded by
`if __name__ == "__main__":` at `:831-832`.

**Status:** Confirmed with a nuance. Importing `app` would execute the engine creation and
`create_all` (a second engine / second schema creation), but would **not** re-run `main()` or
the UI because of the `__main__` guard. The "whole file" wording is therefore slightly
imprecise. The circular-import / duplicate-module risk is real if `gmail_inbox.ui` imports
`app` while `app` is running as `__main__`.

**Implication:** Never import `app` from the Gmail package. In `app.py`, pass the already
defined `analyze_email` function object into `render_inbox_tab(analyze_fn=analyze_email)`.
Keep the `gmail_inbox.ui` import inside the flag block so the flag-off path does not import
the package at all.

## C6 — Inspect must use a safe view, not `display_results()`

**Claim (steps):** `display_results()` renders email-derived text (subject, sender, reply-to)
and the AI explanation with `st.write`, which is Markdown. A Markdown image in an email would
make the browser fetch a remote URL, breaking security rules 4 and 5. Build a new
`gmail_inbox/safe_view.py`. Email-derived and LLM text is shown only with `st.text` / `st.code`.
No `unsafe_allow_html` with anything from an email. Do not edit `display_results()`.

**Verified:** `display_results` is defined at `app.py:512-573`. It uses `st.write` at
`:521-524` for subject/sender/reply-to, `:568` for the explanation, and `:573` for
recommendations. Those are Markdown paths. Findings and URL cards use `st.markdown` with
`unsafe_allow_html` at `:535-542` and `:552-559`, but the values are passed through
`html.escape` first. There is no `st.text` / `st.code` for email content.

**Status:** Confirmed. Nuance: the finding/URL HTML cards are escaped, so they are not direct
HTML injection; the concrete remote-fetch risk is the unescaped `st.write` Markdown paths
(subject, sender, reply-to, explanation, recommendations). `safe_view.py` should still avoid
`unsafe_allow_html` for any email- or LLM-derived content.

**Implication:** Add `gmail_inbox/safe_view.py` for the Gmail Inspect view. Use `st.text` or
`st.code` for all email-derived and LLM text. Leave `display_results()` untouched for the
existing Analyze Email and Email History flows.

## C7 — Indicator mapping and new checks

**Claim (steps):** Names such as `display_name_mismatch` and `lookalike_domain` do not exist.
Findings are text labels. There are no attachment or hidden-text checks. `flagging.py` maps
existing finding labels to indicator IDs with a lookup table and adds the new checks
(display-name mismatch, risky attachment, hidden text, injection signals) itself. The existing
score is never changed.

**Verified:** `analyze_email` produces these text labels: "Sender address unavailable",
"Sender and Reply-To domains differ", `"{mechanism} authentication {value}"` for SPF/DKIM/DMARC,
the six `SUSPICIOUS_TERMS` labels ("Urgent language", "Account threat", "Credential request",
"Payment or prize lure", "Sensitive information request", "Unusual secrecy or pressure"),
"Suspicious URL characteristics", and "Multiple links" (`app.py:340-396`). There is no
`display_name_mismatch` or `lookalike_domain`. `parse_eml` skips parts with
`Content-Disposition: attachment` (`app.py:239`) and never records filenames, content types,
or attachment bytes. There is no hidden-text logic; the only `visibility: hidden` match is the
unrelated CSS rule for `footer` at `app.py:180`. The app does have a domain-mismatch finding
("Sender and Reply-To domains differ"), but that is not a display-name-versus-domain check.

**Status:** Confirmed.

**Implication:** `flagging.py` needs a lookup table from the existing text labels to internal
indicator IDs, plus separate new checks for display-name mismatch, risky attachment extensions,
hidden text, and injection signals. Do not modify `analyze_email`, its score, or its finding
labels.

## C8 — Do not reuse `generate_ai_explanation()`

**Claim (steps):** `generate_ai_explanation()` sends up to 1,200 body characters and full URLs,
and its output is rendered as Markdown. Do not use it on the Gmail path. Use the new
`llm_guard.py`. Reuse the same pattern the existing code already uses: model from `GROQ_MODEL`
(default `openai/gpt-oss-20b`) and `response_format={"type": "json_object"}`. That pattern
already works in the app, which settles plan item 11.1.

**Verified:** `generate_ai_explanation` is defined at `app.py:429-505`. Its evidence dict at
`:445-451` includes `subject`, `sender`, `reply_to`, `authentication`, `urls`, `findings`,
`risk_score`, `risk_level`, and `body_excerpt`. `body_excerpt` is `body[:1200]` from
`:421`; `urls` are full URL objects, and `findings[].details` can also contain full URLs
(`:387`). The model comes from `get_secret("GROQ_MODEL", DEFAULT_MODEL)` at `:431`, and the
request uses `response_format={"type": "json_object"}` at `:459` (with
`max_completion_tokens=700` at `:457`). The output is displayed with `st.write` at
`:568` and `:573`.

**Status:** Confirmed in code. Nuance: I verified the request/response pattern statically; I
did not run Groq or read secrets, so runtime acceptance of JSON mode by the model is not
independently tested here. The new `llm_guard.py` must use its own sanitized evidence object
and a ~400-token cap, not reuse this 1,200-character/full-URL payload or the 700-token cap.

**Implication:** The Gmail Inspect path must call `llm_guard.py`, never
`generate_ai_explanation()`. Reuse the model/`json_object` pattern, but apply the new
delimiters, sanitization, contradiction check, and fallback.

## C9 — Test suite and the flag-off/isolation gate

**Claim (steps):** There are no tests, no `.gitignore`, and no `.streamlit/` folder. Create
`tests/gmail_inbox/` and `.gitignore`. Replace the "existing test suite still passes" gate
with: with the flag off the app behaves exactly as before (paste and upload still work), and
`git diff main` stays inside the allowed folders.

**Verified:** Before this task, `git ls-files` showed only `.devcontainer/devcontainer.json`,
`README.md`, `app.py`, and `requirements.txt`. There was no `.gitignore`, no `.streamlit/`,
no `tests/`, no `fixtures/`, and no `tools/`. This task creates `.gitignore`,
`.streamlit/config.toml`, and `.streamlit/secrets.toml.example`, but still no tests/fixtures/
tools. `app.py` is not modified by this task.

**Status:** Confirmed for the pre-task state. Nuance: after this task, the first half of the
claim ("no .gitignore, no .streamlit/") is no longer true for the working tree; the replacement
gate is the correct one. The flag-off behavior is unchanged only because `app.py` is untouched
here; the eventual hook must keep the three-option path identical when the flag is off.

**Implication:** Keep `app.py` behavior identical when `ENABLE_GMAIL_INBOX` is off. For the
eventual isolation check, `git diff main` should touch only the allowed folders/files:
`gmail_inbox/`, `tests/`, `fixtures/`, `tools/`, `app.py` (about 8 lines), `requirements*.txt`,
`.gitignore`, `.streamlit/*.example`, and `.streamlit/config.toml`. In this task, the diff is
limited to the scaffolding files listed in the task.

## C10 — `pytest` belongs in `requirements-dev.txt`

**Claim (steps):** Cloud installs everything in `requirements.txt`. Put `pytest` in
`requirements-dev.txt`.

**Verified:** `requirements.txt` contains `streamlit>=1.36,<2`, `groq>=0.11`,
`SQLAlchemy>=2.0,<3`, and `psycopg[binary]>=3.2`; it has no `pytest` line. The plan's
section 2.3 lists `pytest`, but the steps correctly move it to the dev file so Streamlit Cloud
does not install it.

**Status:** Confirmed.

**Implication:** `requirements-dev.txt` contains `pytest`. `requirements.txt` contains the
three Google packages appended without changing the existing four lines. Do not add `pytest`
to `requirements.txt`.

## C11 — Temporary `gmail.insert` for seeding

**Claim (steps):** The seeding script needs `gmail.insert`, and the plan also says "no other
scope on the consent screen". These conflict. Add `gmail.insert` to the consent screen
temporarily, seed, then remove it and confirm the consent screen shows read-only only
(steps 2.6 and 2.7).

**Verified:** The two documents conflict as described: plan section 2.1/2.2 says add only
`.../auth/gmail.readonly`; steps sections 2.2/2.6/2.7 say add `gmail.insert` temporarily for
the dev-only seeding script, then remove it and re-check the consent screen. `app.py` contains
no seeding code and no scope handling. This task does not create `tools/seed_test_inbox.py`
and does not change Google Cloud.

**Status:** Confirmed as a documentation conflict; the steps override the plan.

**Implication:** The runtime app must request only `gmail.readonly` and refuse any other
granted scope. `gmail.insert` is a temporary dev-only credential/scope for seeding, removed
immediately after seeding. Never add `gmail.modify`. After removal, re-run the smoke test and
confirm the consent screen shows read-only only.

## C12 — Callback and sidebar auto-select

**Claim (steps):** After Google redirects back, the sidebar radio resets to its default page
("Analyze Email"), so the OAuth callback would never run. The hook must auto-select
"Gmail Inbox" when `code` and `state` are in `st.query_params`.

**Verified:** `app.py:592-596` calls `st.radio` with no `key` and no `index`, so Streamlit
defaults to the first option, "Analyze Email". The OAuth callback would live in the Gmail
page/hook, which is not rendered on that default page.

**Status:** Confirmed for current behavior. Nuance/limitation: with the current radio (no
key), the hook alone cannot change which option is selected. `app.py` must bind the radio to a
session-state key (for example `key="page"`) and the hook must set that state before the
radio renders, or `app.py` must inspect `st.query_params` before the radio. Since this task
does not edit `app.py`, the auto-select change is a required follow-up in Phase 3, not
implemented here.

**Implication:** In `app.py`, use a key for the radio; when the flag is on and `code`/`state`
are present in `st.query_params`, set the Gmail page before rendering the radio. Handle the
callback at the top of the Gmail page, verify state/PKCE, exchange the code, check the granted
scope, store credentials in `st.session_state`, and clear the query parameters so the code is
not left in the URL. With the flag off, do not auto-select and do not read OAuth parameters.

## Differences and caveats

1. **Guide path:** the task references `gmail_inbox/docs/` (plural), but the files are in
   `gmail_inbox/doc/` (singular). They were read from `doc/`; no copies were created.
2. **C1:** `analyze_email` returns 12 keys, including `subject`, `sender`, `sender_name`,
   `reply_to`, and `headers`, not only the six listed. The parser's 9-key + body contract is
   unchanged.
3. **C5:** importing `app` would create a second engine and call `create_all`, but `main()` is
   guarded, so the UI would not re-run. The "whole file" wording is imprecise.
4. **C6:** `display_results()` HTML-escapes finding/URL values inside `unsafe_allow_html`
   cards; the Markdown `st.write` paths for subject/sender/reply-to/explanation/recommendations
   are the remote-fetch risk. Build `safe_view.py` with `st.text`/`st.code` regardless.
5. **C7:** `app.py` has a "Sender and Reply-To domains differ" finding, but no
   display-name-versus-domain check, no attachment metadata, and no hidden-text detection.
6. **C8:** `generate_ai_explanation()` also sends `findings` details (which may contain full
   URLs) and uses `max_completion_tokens=700`; the new guard must not reuse that payload or
   token cap. Runtime Groq JSON-mode acceptance was not tested in this task.
7. **C9:** "no .gitignore, no .streamlit/" was true only before Phase 0. This task adds
   `.gitignore` and `.streamlit/config.toml` plus the example, but not `tests/`,
   `fixtures/`, or `tools/`.
8. **C12:** the radio has no key, so the hook cannot by itself switch the selected page.
   `app.py` must add a key and set the page from query parameters before the radio renders.
   This task does not edit `app.py`.
9. **C3:** "about 8 lines" is approximate; a conditional options list plus a branch that only
   calls the hook is small, but a full inline page implementation would be larger.
10. **C11:** no seeding script, temporary scope change, or Google Cloud configuration was
    made in this task; those remain Phase 2 work.

## Scope of this task

Created/modified: `.gitignore`, `.streamlit/config.toml`,
`.streamlit/secrets.toml.example`, `requirements-dev.txt`, the three appended lines in
`requirements.txt`, and the empty `gmail_inbox/` package files (`__init__.py`, `config.py`,
`errors.py`) plus this notes file.

Not done here (out of scope): any `app.py` edit, the tab/radio hook, `auth.py`, `reader.py`,
`parser.py`, `sanitizer.py`, `llm_guard.py`, `flagging.py`, `safe_view.py`, `ui.py`,
fixtures, tests, the seeding script, Google Cloud/secret changes, any push, and any creation
or reading of `.streamlit/secrets.toml`.