"""Execution provenance across the trusted controller and its offline adapters."""
from contextlib import contextmanager
from contextvars import ContextVar

from .integrity import Blocked, Invalid

CONTROLLER = "live_controller"
OFFLINE = "offline_synthetic"
_EXECUTION = ContextVar("portable_execution_origin", default=CONTROLLER)


def current():
    return _EXECUTION.get()


@contextmanager
def offline_io():
    """Python-only adapter scope. Public launchers provide no way to enable it."""
    token = _EXECUTION.set(OFFLINE)
    try:
        yield
    finally:
        _EXECUTION.reset(token)


def evidence_origin(record):
    scope = record.get("execution_origin")
    if scope not in {CONTROLLER, OFFLINE}:
        raise Invalid("Execution evidence has no recognized producer provenance")
    return scope


def require_origin(scope, *records):
    if any(evidence_origin(record) != scope for record in records):
        raise Invalid("Execution evidence mixes offline and live producer provenance")


def require_live(scope):
    if scope != CONTROLLER:
        raise Blocked("Offline synthetic evidence cannot authorize a live operation")


def operational_status(scope):
    return "fixture_only" if scope == OFFLINE else "passed"
