"""Test the Node example with temporary keys. No application credentials are read."""

import json
import secrets
import subprocess
import tempfile
from pathlib import Path

from xsiar.cli import main
from xsiar.files import write


def check() -> None:
    """Pass disposable secrets over a local pipe. Does not exercise account sign-in."""
    example = Path("examples/xcqe_node.mjs").resolve()
    with tempfile.TemporaryDirectory() as temp:
        directory = Path(temp)
        password = secrets.token_hex(24)
        phrase = directory / "pw"
        write(phrase, password.encode())
        for name in ("owner", "a", "b"):
            cmd = [
                "sign-keygen" if name == "owner" else "keygen",
                str(directory / name),
                "--passphrase-file",
                str(phrase),
            ]
            if name != "owner":
                cmd += ["--sign", str(directory / "owner")]
            if main(cmd):
                raise RuntimeError("Cannot create sample keys")
        subprocess.run(
            ["node", str(example)],
            check=True,
            timeout=90,
            input=json.dumps(
                {"directory": temp, "signerPassword": password, "passwords": [password, password]}
            ).encode(),
        )


if __name__ == "__main__":
    check()
