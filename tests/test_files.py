import os

import pytest

from xsiar import XsiarError
from xsiar.files import output, read, write


def test_io(tmp_path):
    path = tmp_path / "new"
    with pytest.raises(RuntimeError), output(path) as f:
        f.write(b"partial")
        raise RuntimeError
    assert not list(tmp_path.iterdir())
    write(path, b"old")
    with pytest.raises(XsiarError):
        write(path, b"new")
    assert read(path, private=True) == b"old"
    with pytest.raises(XsiarError):
        read(path, 2)
    if os.name == "posix":
        assert path.stat().st_mode & 0o777 == 0o600
        path.chmod(0o644)
        with pytest.raises(XsiarError):
            read(path, private=True)
