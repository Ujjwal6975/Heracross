"""One cluster-policy change at a time.

Enforce takes several seconds (probe, apply, wait for Calico, re-probe).
Two overlapping changes would each record the other's effect as their own
before/after evidence, and a double-click used to enforce the same policy
twice. Every state change takes this lock; a second request while one is
running is refused immediately with 409 instead of queueing behind it.
"""

import threading
from contextlib import contextmanager

from fastapi import HTTPException

_lock = threading.Lock()
_running: str | None = None


@contextmanager
def exclusive(what: str):
    global _running
    if not _lock.acquire(blocking=False):
        raise HTTPException(
            status_code=409,
            detail=f"Another policy change is still running ({_running or 'in progress'}). Wait for it to finish, then try again.",
        )
    _running = what
    try:
        yield
    finally:
        _running = None
        _lock.release()


def busy() -> str | None:
    return _running
