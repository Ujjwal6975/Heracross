"""Shows the audit chain detecting tampering, without damaging the real log.

Copies backend/heracross.db to a temporary file, verifies the copy, then
edits one event in the copy (as an insider covering their tracks might) and
verifies again:

    backend\\.venv\\Scripts\\python.exe scripts\\tamper_demo.py [--seq N]
"""

import argparse
import shutil
from contextlib import closing
import sqlite3
import sys
import tempfile
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[1] / "backend"
sys.path.insert(0, str(BACKEND))

from app import audit_log, store  # noqa: E402


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--seq", type=int, help="event to tamper with (default: the first 'approved' event)")
    args = parser.parse_args()

    source = BACKEND / "heracross.db"
    if not source.exists():
        sys.exit("No backend/heracross.db yet. Run the loop once first (e.g. scripts/e2e_demo.py).")

    with tempfile.TemporaryDirectory() as tmp:
        copy = Path(tmp) / "audit-copy.db"
        shutil.copy(source, copy)
        store.DB_PATH = copy
        store._schema_ready_for = None

        before = audit_log.verify()
        print(f"Copy verifies: valid={before.valid}, {before.events} events")

        # sqlite3's own context manager commits but doesn't close; on Windows
        # an open handle would stop the temp directory from being removed.
        with closing(sqlite3.connect(copy)) as conn, conn:
            seq = args.seq or conn.execute("SELECT seq FROM audit_events WHERE action = 'approved' ORDER BY seq LIMIT 1").fetchone()[0]
            actor = conn.execute("SELECT actor FROM audit_events WHERE seq = ?", (seq,)).fetchone()[0]
            conn.execute("UPDATE audit_events SET actor = 'nobody' WHERE seq = ?", (seq,))
        print(f"Tampered with event #{seq}: actor '{actor}' rewritten to 'nobody'")

        after = audit_log.verify()
        print(f"Copy verifies: valid={after.valid}, first bad event #{after.first_bad_seq}: {after.reason}")
    print("The real audit log was not modified.")


if __name__ == "__main__":
    main()
