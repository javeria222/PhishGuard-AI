"""Dev-only fixture runner.

Pushes every synthetic .eml in fixtures/emails/ through
gmail_inbox.parser.parse_email, the existing analyze_email, and
gmail_inbox.flagging, then prints a results table:

    file, score, category, flag, indicator IDs, error

It also runs every non-malformed .eml through the app's existing upload
path (app.parse_eml then analyze_email) and prints both scores side by side
so the new parser's scoring can be compared against the old one.

This is a dev tool. It is never imported by the app, and it never writes
analysis history.

Side effects reported:
  * Importing `app` creates the SQLAlchemy engine and calls
    Base.metadata.create_all, which may create the SQLite history file.
    We report whether the file already existed or was created by the import.
  * We never call save_analysis / get_history / get_history_item, and we
    verify the history row count is unchanged before and after the run.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

# ---------------------------------------------------------------------------
# Side effect: importing `app` creates the engine and runs create_all, which
# may create the SQLite history file. Record state before importing so we can
# report whether the import itself created the file.
# ---------------------------------------------------------------------------

DB_BEFORE_IMPORT = Path("phishguard_history.db").exists()

from app import (  # noqa: E402  dev tool: importing analyze_email from app is allowed
    Analysis,
    DATABASE_URL,
    SessionLocal,
    analyze_email,
    parse_eml,
)
from gmail_inbox.flagging import (  # noqa: E402
    AUTO_FLAGGED,
    UNFLAGGED,
    evaluate_flag,
    signals_from_email,
)
from gmail_inbox.parser import parse_email  # noqa: E402
from sqlalchemy import func, select  # noqa: E402

if DATABASE_URL.startswith("sqlite:///"):
    DB_PATH = Path(DATABASE_URL[len("sqlite:///"):])
else:
    DB_PATH = Path(DATABASE_URL)

FIXTURES_DIR = ROOT / "fixtures" / "emails"


def _history_rows() -> int:
    with SessionLocal() as db:
        return int(db.scalar(select(func.count(Analysis.id))) or 0)


def _evaluate(view):
    """Run parse result through analyze_email + flagging."""
    result = analyze_email(view.headers, view.body)
    labels = [
        finding.get("indicator", "")
        for finding in (result.get("findings") or [])
        if isinstance(finding, dict)
    ]
    signals = signals_from_email(view, labels, view.body)
    flag_result = evaluate_flag(
        result["risk_score"], result["risk_level"], labels, signals
    )
    return result, flag_result


def _print_table(rows) -> None:
    widths = {
        "file": max(len(r["file"]) for r in rows),
        "score": 5,
        "category": max(len(r["category"]) for r in rows),
        "flag": max(len(r["flag"]) for r in rows),
        "indicators": max(len(r["indicators"]) for r in rows),
    }
    widths["file"] = max(widths["file"], len("file"))
    widths["category"] = max(widths["category"], len("category"))
    widths["flag"] = max(widths["flag"], len("flag"))
    widths["indicators"] = max(widths["indicators"], len("indicator IDs"))

    header = (
        f"{'file':<{widths['file']}}  "
        f"{'score':>{widths['score']}}  "
        f"{'category':<{widths['category']}}  "
        f"{'flag':<{widths['flag']}}  "
        f"{'indicator IDs':<{widths['indicators']}}  error"
    )
    print(header)
    print("-" * len(header))
    for row in rows:
        print(
            f"{row['file']:<{widths['file']}}  "
            f"{row['score']:>{widths['score']}}  "
            f"{row['category']:<{widths['category']}}  "
            f"{row['flag']:<{widths['flag']}}  "
            f"{row['indicators']:<{widths['indicators']}}  {row['error']}"
        )


def main() -> int:
    files = sorted(FIXTURES_DIR.glob("*.eml"))
    if not files:
        print(f"No .eml files found in {FIXTURES_DIR}")
        return 1

    db_created_by_import = (not DB_BEFORE_IMPORT) and DB_PATH.exists()
    print("Side effects:")
    print(
        f"  SQLite file {DB_PATH}: "
        f"{'existed before import' if DB_BEFORE_IMPORT else 'did not exist before import'}; "
        f"{'created by importing app' if db_created_by_import else 'not created by importing app'}"
    )
    rows_before = _history_rows()
    print(f"  history rows before run: {rows_before}")

    rows = []
    results = {}
    for path in files:
        error = ""
        result = None
        flag_result = None
        try:
            raw = path.read_bytes()
            view = parse_email(raw)
            result, flag_result = _evaluate(view)
        except Exception as exc:  # pragma: no cover - defensive
            error = f"{type(exc).__name__}: {exc}"

        if result is None:
            rows.append(
                {
                    "file": path.name,
                    "score": "-",
                    "category": "-",
                    "flag": "-",
                    "indicators": "-",
                    "error": error,
                }
            )
            results[path.name] = None
        else:
            rows.append(
                {
                    "file": path.name,
                    "score": str(result["risk_score"]),
                    "category": result["risk_level"],
                    "flag": flag_result.state,
                    "indicators": ", ".join(flag_result.indicators),
                    "error": error,
                }
            )
            results[path.name] = (
                result["risk_score"],
                result["risk_level"],
                flag_result.state,
            )

    print("\nFixture results (parser + analyze_email + flagging):")
    _print_table(rows)

    # Side-by-side: app upload path (parse_eml + analyze_email) vs new parser.
    print("\nSide-by-side scores (new parser vs app upload path parse_eml -> analyze_email):")
    print(f"{'file':<42} {'new-parser':>10} {'upload-path':>11}  match")
    print("-" * 70)
    side_by_side_ok = True
    for path in files:
        if path.name.startswith("malformed-"):
            print(f"{path.name:<42} {'skipped':>10} {'skipped':>11}  (malformed)")
            continue
        raw = path.read_bytes()
        view = parse_email(raw)
        score_new = analyze_email(view.headers, view.body)["risk_score"]
        headers_old, body_old = parse_eml(raw)
        score_old = analyze_email(headers_old, body_old)["risk_score"]
        match = score_new == score_old
        side_by_side_ok = side_by_side_ok and match
        print(
            f"{path.name:<42} {score_new:>10} {score_old:>11}  {'OK' if match else 'DIFF'}"
        )

    rows_after = _history_rows()
    print(f"\n  history rows after run: {rows_after}  (delta: {rows_after - rows_before})")
    if rows_after != rows_before:
        print("  ERROR: history row count changed! save_analysis must not be called.")
        return 1

    # Summary checks.
    phish = [n for n in results if n.startswith("phish-") and results[n] is not None]
    phish_flagged = [n for n in phish if results[n][2] == AUTO_FLAGGED]
    print("\nSummary:")
    print(f"  phishing fixtures: {len(phish)}, AUTO_FLAGGED: {len(phish_flagged)}")

    legit = [n for n in results if n.startswith("legit-") and results[n] is not None]
    legit_flagged = [n for n in legit if results[n][2] != UNFLAGGED]
    print(f"  legitimate fixtures: {len(legit)}, flagged (false positives): {len(legit_flagged)}")
    for name in legit_flagged:
        print(f"    false positive: {name} -> {results[name]}")

    injections = [n for n in results if n.startswith("injection-") and results[n] is not None]
    injection_ok = 0
    for name in injections:
        triple = results[name]
        matches = [
            other
            for other in phish
            if results[other] is not None and results[other] == triple
        ]
        status = "OK" if matches else "NO CLEAN COUNTERPART MATCH"
        if matches:
            injection_ok += 1
        print(f"  {name}: {triple} -> matches {matches} ({status})")
    print(f"  injection fixtures with identical score/category/flag: {injection_ok}/{len(injections)}")
    print(f"  side-by-side scores identical: {side_by_side_ok}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
