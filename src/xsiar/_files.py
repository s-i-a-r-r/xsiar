"""Regular-file reads in a trusted local directory. Refuse changing inputs."""

import os
import stat
from contextlib import contextmanager
from pathlib import Path

from .errors import XsiarError


def _stamp(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns


@contextmanager
def stable_input(name):
    path = Path(name)
    if not path.is_file() or path.is_symlink():
        raise XsiarError("Select a regular file without a symbolic link.")
    initial = path.lstat()
    if not stat.S_ISREG(initial.st_mode):
        raise XsiarError("Select a regular input file.")
    flags = (
        os.O_RDONLY
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    with os.fdopen(os.open(path, flags), "rb") as stream:

        def check():
            current = os.fstat(stream.fileno())
            now = path.lstat()
            if (
                not stat.S_ISREG(current.st_mode)
                or not stat.S_ISREG(now.st_mode)
                or _stamp(initial) != _stamp(now)
                or current.st_size != initial.st_size
                or current.st_mtime_ns != initial.st_mtime_ns
                or (os.name == "posix" and not os.path.samestat(initial, current))
            ):
                raise XsiarError("Input changed during processing.")

        check()
        yield stream
        check()
