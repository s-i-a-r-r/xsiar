"""Trusted local directory operations. No secure deletion guarantee."""

import os
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from tempfile import mkstemp
from typing import BinaryIO

from .errors import require


@contextmanager
def source(path: Path, private: bool = False) -> Iterator[BinaryIO]:
    """Check regular files and private modes. Hostile administrators remain out of scope."""
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode))
    fd = os.open(
        path,
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NONBLOCK", 0),
    )
    with os.fdopen(fd, "rb") as f:
        before = os.fstat(fd)
        require(os.path.samestat(info, before) and stat.S_ISREG(before.st_mode))
        if private and os.name == "posix":
            require(before.st_mode & 0o077 == 0)
        yield f
        after = os.fstat(fd)
        require(
            os.path.samestat(after, path.lstat())
            and (before.st_size, before.st_mtime_ns, before.st_ctime_ns)
            == (after.st_size, after.st_mtime_ns, after.st_ctime_ns)
        )


def read(path: Path, limit: int = 16384, private: bool = False) -> bytes:
    """Limit local input bytes. Does not check content semantics."""
    with source(path, private) as f:
        data = f.read(limit + 1)
        require(len(data) <= limit)
        return data


@contextmanager
def output(path: Path) -> Iterator[BinaryIO]:
    """Publish a complete private file without clobbering another. Crashes can leave staging files."""
    require(not os.path.lexists(path))
    fd, name = mkstemp(dir=path.parent, prefix=".xsiar-")
    try:
        with os.fdopen(fd, "wb") as f:
            yield f
            f.flush()
            os.fsync(fd)
        os.link(name, path)
    finally:
        os.unlink(name)


def write(path: Path, data: bytes) -> None:
    """Write one new mode-0600 file. Does not provision filesystem ACLs."""
    with output(path) as f:
        f.write(data)
