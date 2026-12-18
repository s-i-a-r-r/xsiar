"""Disposable interoperability check for standard OpenSSH key files. No server or agent."""

import shutil
import subprocess
import tempfile
from pathlib import Path

from xsiar import ssh


def run():
    if not shutil.which("ssh-keygen"):
        raise SystemExit("OpenSSH ssh-keygen required")
    # Public fixture phrase only. Never pass real passwords as CLI arguments.
    sample = "public test fixture only"
    with tempfile.TemporaryDirectory() as tmp:
        file = Path(tmp) / "disposable.openssh"
        identity = ssh.generate_identity()
        file.write_bytes(ssh.export_identity(identity, passphrase=sample))
        file.chmod(0o600)
        public = subprocess.check_output(
            ["ssh-keygen", "-y", "-P", sample, "-f", str(file)], timeout=15
        )
        if public.split()[:2] != ssh.public_line(identity).split():
            raise AssertionError("OpenSSH export mismatch")
        other = Path(tmp) / "source"
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", sample, "-f", str(other)],
            check=True,
            timeout=15,
        )
        imported = ssh.import_identity(other.read_bytes(), password=sample.encode())
        if (
            ssh.public_line(imported).split()
            != other.with_suffix(".pub").read_bytes().split()[:2]
        ):
            raise AssertionError("OpenSSH import mismatch")
        print(
            "OpenSSH independently confirmed both directions of encrypted Ed25519 interchange."
        )


if __name__ == "__main__":
    run()
