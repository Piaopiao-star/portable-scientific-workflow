"""Canonical runtime task permissions, independent of checkout and staging umask."""
from pathlib import Path
import stat

from .integrity import Invalid, inventory

ENTRYPOINTS = frozenset({"solution/solve.sh", "tests/test.sh"})


def expected_mode(path, kind):
    return 0o755 if kind == "directory" or path in ENTRYPOINTS else 0o644


def task_modes(root, entries=None, *, prepare=False):
    if entries is None:
        entries = inventory(root)
    if not ENTRYPOINTS <= {key for key, row in entries.items() if row["type"] == "file"}:
        raise Invalid("task runtime entrypoint is missing")
    permissions = {}
    for path, kind in [("", "directory"), *((key, row["type"]) for key, row in entries.items())]:
        target = Path(root) / path
        mode = expected_mode(path, kind)
        if prepare:
            target.chmod(mode)
        if stat.S_IMODE(target.lstat().st_mode) != mode:
            raise Invalid(f"task runtime mode must be {mode:04o}: {path or '.'}")
        permissions[path or "."] = mode
    return permissions
