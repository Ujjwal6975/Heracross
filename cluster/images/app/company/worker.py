"""worker (hx-app): background payroll job. Declared flow: worker -> db.

No Service; the small HTTP app is only for the pod's readiness probe.
"""

import threading
import time

import psycopg
from fastapi import FastAPI

from company import seed
from company.common import DATABASE_URL

INTERVAL_S = 20
app = FastAPI(title="Acme worker")
_state = {"runs": 0, "last_error": None}


def _loop():
    while True:
        try:
            with psycopg.connect(DATABASE_URL, connect_timeout=4) as conn:
                seed.ensure_schema_and_seed(conn)
                with conn.cursor() as cur:
                    cur.execute("SELECT count(*) FROM employees")
                    processed = cur.fetchone()[0]
                    cur.execute("INSERT INTO payroll_runs (employees_processed) VALUES (%s)", (processed,))
                    # Keep the table small: the lab runs for days.
                    cur.execute("DELETE FROM payroll_runs WHERE id < (SELECT max(id) - 200 FROM payroll_runs)")
                conn.commit()
            _state["runs"] += 1
            _state["last_error"] = None
        except Exception as exc:  # noqa: BLE001 - a job loop must survive any failure
            _state["last_error"] = f"{exc.__class__.__name__}: {exc}"[:200]
            print(f"worker: payroll run failed: {_state['last_error']}", flush=True)
        time.sleep(INTERVAL_S)


@app.on_event("startup")
def _start():
    threading.Thread(target=_loop, name="payroll", daemon=True).start()


@app.get("/health")
def health():
    return {"status": "ok", "service": "worker", **_state}
