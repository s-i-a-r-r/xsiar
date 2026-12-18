"""Exercise OpenSSH with only a new, temporary local agent and disposable identity."""

import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from unittest.mock import patch

from xsiar import ssh


def run():
    if os.name != "posix" or not all(
        shutil.which(t) for t in ("ssh-agent", "ssh-add", "ssh-keygen")
    ):
        raise SystemExit("Requires POSIX OpenSSH client tools.")
    with tempfile.TemporaryDirectory(prefix="xs-", dir="/tmp") as tmp:
        socket = Path(tmp) / "agent"
        env = {**os.environ, "SSH_AUTH_SOCK": str(socket)}
        agent = subprocess.Popen(
            ["ssh-agent", "-D", "-a", str(socket)], env=env, stdout=subprocess.DEVNULL
        )
        try:
            for _ in range(100):
                if socket.is_socket():
                    break
                time.sleep(0.03)
            if not socket.is_socket():
                raise RuntimeError("Temporary agent failed")
            key = ssh.generate_identity()
            wrapped = ssh.protect_identity(key, passphrase="public integration test phrase")
            recovered = ssh.unlock_identity(
                wrapped, passphrase="public integration test phrase"
            )
            pub = Path(tmp) / "example.pub"
            pub.write_bytes(ssh.public_line(key))
            with patch.dict(os.environ, {"SSH_AUTH_SOCK": str(socket)}):
                ssh.add_identity(recovered, seconds=3)
            subprocess.run(["ssh-add", "-T", str(pub)], env=env, timeout=10, check=True)
            print("OpenSSH verified the agent signature against the generated public key.")
            for _ in range(25):
                time.sleep(0.25)
                check = subprocess.run(
                    ["ssh-add", "-l"], env=env, capture_output=True, timeout=5
                )
                if check.returncode == 1 and agent.poll() is None:
                    break
            else:
                raise RuntimeError("Identity was not removed by the expiry deadline")
            print("Temporary agent expired the identity.")
        finally:
            agent.terminate()
            agent.wait(timeout=5)


if __name__ == "__main__":
    run()
