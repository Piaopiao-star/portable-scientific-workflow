"""Trusted controller file and receipt primitives."""
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import tempfile

HASH = re.compile(r"[a-f0-9]{64}")
PUBLIC_CAP = 2 * 1024**3
OUTPUT_CAP = 1024**3


class Invalid(ValueError):
    pass


class Blocked(RuntimeError):
    pass


def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise Invalid(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def invalid_constant(value):
    raise Invalid(f"invalid JSON constant {value}")


def parse(text):
    return json.loads(text, object_pairs_hook=unique_pairs, parse_constant=invalid_constant)


def read(path):
    regular(path)
    return parse(path.read_text(encoding="utf-8"))


def regular(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise Invalid(f"expected an unlinked regular file at {path}")
    return info


def path_key(value):
    if not isinstance(value, str) or not value or any(ord(c) < 32 or c == "\\" for c in value):
        raise Invalid(f"invalid relative path {value!r}")
    path = PurePosixPath(value)
    if path.is_absolute() or path.as_posix() != value or any(p in ("", ".", "..") for p in value.split("/")):
        raise Invalid(f"path escapes its root or is non-canonical: {value!r}")
    return value


def real_directory(path):
    absolute = Path(os.path.abspath(path))
    for parent in (*reversed(absolute.parents), absolute):
        if not stat.S_ISDIR(parent.lstat().st_mode):
            raise Invalid(f"not a real directory: {parent}")
    return absolute


def sha(path):
    regular(path)
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def encoded(value):
    return (json.dumps(value, indent=2, sort_keys=True, allow_nan=False, ensure_ascii=False) + "\n").encode()


def identity(value):
    return hashlib.sha256(encoded(value)).hexdigest()


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".receipt-")
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(encoded(value))
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
    finally:
        Path(tmp).unlink(missing_ok=True)


def inventory(root, *, cap=None):
    root = real_directory(root)
    result = {}
    total = 0
    aliases = set()
    for item in sorted(root.rglob("*")):
        key = path_key(item.relative_to(root).as_posix())
        if key.casefold() in aliases:
            raise Invalid(f"case-colliding path {key}")
        aliases.add(key.casefold())
        info = item.lstat()
        if stat.S_ISDIR(info.st_mode):
            result[key] = {"type": "directory"}
        else:
            info = regular(item)
            total += info.st_size
            if cap is not None and total > cap:
                raise Invalid(f"tree exceeds {cap} bytes")
            result[key] = {"type": "file", "bytes": info.st_size, "sha256": sha(item),
                           "executable": bool(info.st_mode & 0o111)}
    return result


def validate(entries):
    if not isinstance(entries, dict):
        raise Invalid("manifest entries must be a path-keyed object")
    aliases = set()
    for key, row in entries.items():
        path_key(key)
        if key.casefold() in aliases:
            raise Invalid(f"case-colliding path {key}")
        aliases.add(key.casefold())
        for parent in PurePosixPath(key).parents:
            if parent.as_posix() != "." and entries.get(parent.as_posix()) != {"type": "directory"}:
                raise Invalid(f"missing or non-directory parent for {key}")
        if row == {"type": "directory"}:
            continue
        if (not isinstance(row, dict) or set(row) != {"type", "bytes", "sha256", "executable"}
                or row["type"] != "file" or type(row["bytes"]) is not int or row["bytes"] < 0
                or not isinstance(row["sha256"], str) or not HASH.fullmatch(row["sha256"])
                or type(row["executable"]) is not bool):
            raise Invalid(f"malformed manifest entry {key}")
    return entries


def verify(root, entries, *, cap=None):
    if validate(entries) != inventory(root, cap=cap):
        raise Invalid(f"manifest mismatch at {root}")


def private_fingerprints(task_entries, private_entries):
    public = file_digests(subtree(task_entries, "environment/public"))
    hidden = file_digests(private_entries)
    hidden.update(row["sha256"] for name, row in task_entries.items()
                  if name.startswith(("tests/", "solution/")) and row["type"] == "file")
    # Scorer source and query geometry intentionally have public and private copies.
    return hidden - public


def subtree(entries, name):
    if entries.get(name) != {"type": "directory"}:
        raise Invalid(f"missing required directory {name}")
    return {key[len(name)+1:]: value for key, value in entries.items() if key.startswith(name+"/")}


def file_digests(entries):
    return {row["sha256"] for row in entries.values() if row["type"] == "file"}
