"""Small shared helpers: atomic private file writes and one path-resolution rule
that the policy engine AND the tools both use (so what is checked is what is opened)."""
from __future__ import annotations

import os
import uuid
from pathlib import Path


def atomic_write(path, text: str, mode: int = 0o600, fsync: bool = True) -> None:
    """Write via a unique temp file created with restrictive permissions, then rename."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{uuid.uuid4().hex}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        with os.fdopen(fd, "w") as f:
            f.write(text)
            f.flush()
            if fsync:
                os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        try:
            tmp.unlink()
        except FileNotFoundError:
            pass


def resolve_path(p: str, base: str | None = None) -> str:
    """Expand ~, join to `base` if relative, then realpath().

    realpath() resolves symlinks BEFORE '..' components, exactly like the kernel,
    so `link/../x` cannot be used to hide where a path really points.
    """
    p = os.path.expanduser(str(p).strip().strip("\"'"))
    if base and not os.path.isabs(p):
        p = os.path.join(os.path.expanduser(base), p)
    if os.name == "nt":                       # NTFS: alternate data streams, trailing dots/spaces
        drive, rest = os.path.splitdrive(p)
        p = drive + rest.split(":")[0].rstrip(". ")
    return os.path.realpath(p)


def norm_key(p: str, base: str | None = None) -> str:
    """Comparison form: resolved, forward slashes, case-folded."""
    return resolve_path(p, base).replace("\\", "/").casefold()
