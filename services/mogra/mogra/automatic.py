"""Launch Tor and i2pd without changing system services or network settings."""

import asyncio
import contextlib
import os
import shutil
import signal
import socket
import tempfile
from pathlib import Path

from . import sam
from .profile import check
from .site import safe_dir, state_root


def executable(name):
    binary = shutil.which(name, path="/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/bin")
    check(binary, "Install the tor and i2pd Linux packages before starting MOGRA")
    return binary


def port_number():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


async def stop_process(process):
    with contextlib.suppress(ProcessLookupError):
        os.killpg(process.pid, signal.SIGTERM)
    try:
        await asyncio.wait_for(process.wait(), 5)
    except TimeoutError:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(process.pid, signal.SIGKILL)
        await process.wait()


@contextlib.asynccontextmanager
async def routers(room, directory, stopping):
    tor, i2pd = executable("tor"), executable("i2pd")
    certs = next((p for p in (Path("/usr/share/i2pd/certificates"),
                              Path("/var/lib/i2pd/certificates"), Path("/etc/i2pd/certificates"))
                  if (p / "reseed").is_dir()), None)
    check(certs, "Install the i2pd reseed certificates from your distribution")
    folder = state_root() / room
    # Distribution AppArmor profiles normally grant access to the user's .i2pd tree.
    i2p_root = Path.home() / ".i2pd"
    i2p_root.mkdir(mode=0o700, exist_ok=True)
    i2p_dir = i2p_root / ("mogra-" + room)
    for path in (folder, folder / "tor", i2p_dir, i2p_dir / "empty"):
        path.mkdir(mode=0o700, exist_ok=True)
        safe_dir(path)
    sam_port = port_number()
    # Use a native config file. Older i2pd releases parse boolean CLI switches differently.
    config = i2p_dir / "managed.conf"
    config_options = [
        f"tunconf={i2p_dir}/empty/tunnels.conf", f"tunnelsdir={i2p_dir}/empty",
        f"certsdir={certs}", "reseed.verify=true", "daemon=false", "service=false",
        "notransit=true", "loglevel=none", "http.enabled=false", "httpproxy.enabled=false",
        "socksproxy.enabled=false", "i2pcontrol.enabled=false", "bob.enabled=false",
        "i2cp.enabled=false", "upnp.enabled=false", "sam.enabled=true", "sam.address=127.0.0.1",
        f"sam.port={sam_port}", "sam.portudp=0",
    ]
    check(all("\n" not in v and "\r" not in v for v in config_options), "Unsupported state path")
    config.write_text("\n".join(config_options) + "\n")
    torrc = directory / "torrc"
    torrc.touch(mode=0o600)
    commands = (
        [tor, "-f", str(torrc), "--DataDirectory", str(folder / "tor"),
         "--SocksPort", f"unix:{directory}/tor IsolateSOCKSAuth", "--ClientOnly", "1",
         "--AvoidDiskWrites", "1", "--Log", "err stderr"],
        [i2pd, f"--datadir={i2p_dir}", f"--conf={config}"],
    )
    async with contextlib.AsyncExitStack() as stack:
        children = []
        diagnostics = []
        for cmd in commands:
            output = stack.enter_context(tempfile.TemporaryFile())
            diagnostics.append(output)
            child = await asyncio.create_subprocess_exec(
                *cmd, stdin=asyncio.subprocess.DEVNULL, stdout=output,
                stderr=output, start_new_session=True)
            stack.push_async_callback(stop_process, child)
            children.append(child)
        async with asyncio.timeout(35):
            while True:
                check(not stopping.is_set(), "Startup interrupted")
                for child, cmd, output in zip(children, commands, diagnostics, strict=True):
                    if child.returncode is not None:
                        output.seek(0)
                        detail = output.read(4096).decode(errors="replace").splitlines()
                        raise ValueError(f"{Path(cmd[0]).name} startup failed: " + (detail[-1][:180] if detail else str(child.returncode)))
                if (directory / "tor").is_socket():
                    try:
                        async with sam.connection(sam_port):
                            break
                    except ConnectionRefusedError:
                        pass
                await asyncio.sleep(.1)
        yield children, sam_port
