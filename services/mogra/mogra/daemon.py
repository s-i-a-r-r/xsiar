"""One locally controlled worker and one SSH circuit per room."""

import asyncio
import contextlib
import os
import secrets
import shutil
import signal
import socket
import stat
import sys
import tempfile
from pathlib import Path

from .profile import ROOM, check, parse, ssh_config
from .proxy import relay


def room_path(room):
    check(os.name == "posix", "This build requires a Unix desktop with OpenSSH")
    check(ROOM.fullmatch(room), "Use a lowercase room name of up to 24 characters")
    root = Path(f"/tmp/mogra-{os.getuid()}")
    for path in (root, root / room):
        path.mkdir(mode=0o700, exist_ok=True)
        info = path.lstat()
        check(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
              and stat.S_IMODE(info.st_mode) == 0o700, "Unsafe runtime directory")
    return root / room


def control(room, operation):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(18)
        sock.connect(str(room_path(room) / "control"))
        sock.sendall(operation.encode() + b"\n")
        with sock.makefile("rb") as stream:
            return stream.readline(300).decode().strip()


async def serve(room, raw):
    import fcntl

    auto = raw.startswith(b"AUTO ")
    if auto:
        from .profile import port

        profile = {"listen_port": port(int(raw[5:])), "sites": {}}
    else:
        profile = parse(raw)
    state = room_path(room)
    ssh = shutil.which("ssh", path=os.defpath)
    check(auto or (ssh and os.environ.get("SSH_AUTH_SOCK")), "OpenSSH and a loaded SSH agent are required")
    stopped_clients = []
    with (state / "lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError("Room already running or starting") from None
        admin = state / "control"
        admin.unlink(missing_ok=True)
        with tempfile.TemporaryDirectory(prefix="s", dir=state) as tmp:
            directory = Path(tmp)
            if not auto:
                ssh_config(profile, directory)
            await run_worker(profile, directory, admin, ssh, room, auto, stopped_clients)
    for writer in stopped_clients:
        writer.write(b"Stopped\n")
        with contextlib.suppress(OSError):
            await writer.drain()
        writer.close()


async def run_worker(profile, directory, admin, ssh, room, auto, stopped_clients):
    from .automatic import routers, stop_process

    stopping = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stopping.set)
    async with contextlib.AsyncExitStack() as stack:
        if auto:
            processes, sam_port = await stack.enter_async_context(routers(room, directory, stopping))
        else:
            process = await asyncio.create_subprocess_exec(
                ssh, "-F", str(directory / "ssh.conf"), "-N", "-T",
                "-J", "entry,middle", "-D", str(directory / "web"),
                "-L", f'{directory}/tor:127.0.0.1:{profile["tor_port"]}', "exit",
                stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL, start_new_session=True,
                env={"SSH_AUTH_SOCK": os.environ["SSH_AUTH_SOCK"], "PATH": os.defpath,
                     "SHELL": "/bin/sh", "LC_ALL": "C"},
            )
            stack.push_async_callback(stop_process, process)
            processes, sam_port = [process], None
        await proxy_loop(profile, directory, admin, stopping, processes, sam_port, stopped_clients)


async def proxy_loop(profile, directory, admin, stopping, processes, sam_port, stopped_clients):
    tor_token = secrets.token_hex(24).encode("ascii")
    clients = set()
    waiters = set()
    servers = []
    status = f'Running at socks5h://127.0.0.1:{profile["listen_port"]}'

    if sam_port:
        status += " (automatic mode; overlay circuits build on demand)"

    def accept(reader, writer):
        if len(clients) >= (32 if sam_port else 128):
            writer.close()
            return
        task = asyncio.create_task(relay(reader, writer, directory, profile["sites"], tor_token, sam_port))
        clients.add(task)
        task.add_done_callback(clients.discard)

    async def manage(reader, writer):
        try:
            async with asyncio.timeout(4):
                command = await reader.readline()
            if command == b"stop\n":
                stopped_clients.append(writer)
                stopping.set()
                return
            if command == b"sam\n" and sam_port:
                writer.write(f"{sam_port}\n".encode())
            else:
                writer.write((status + "\n").encode() if command == b"status\n" else b"Unknown command\n")
            await writer.drain()
        except (OSError, ValueError, TimeoutError):
            pass
        writer.close()

    try:
        async with asyncio.timeout(35):
            while not all((directory / n).is_socket() for n in (("tor",) if sam_port else ("web", "tor"))):
                check(all(p.returncode is None for p in processes), "Relay setup failed. Check SSH agent, host pins and forwarding permissions")
                check(not stopping.is_set(), "Startup interrupted")
                await asyncio.sleep(0.05)
        check(all(p.returncode is None for p in processes), "Relay connection closed")
        servers.append(await asyncio.start_server(accept, "127.0.0.1", profile["listen_port"]))
        servers.append(await asyncio.start_unix_server(manage, admin, limit=128))
        print(status, flush=True)
        sys.stdout.close()
        waiters = {asyncio.create_task(stopping.wait()), *(asyncio.create_task(p.wait()) for p in processes)}
        await asyncio.wait(waiters, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for server in servers:
            server.close()
        for task in clients | waiters:
            task.cancel()
        await asyncio.gather(*(clients | waiters), return_exceptions=True)
        admin.unlink(missing_ok=True)
        # A stop requester keeps its admin connection open until both routers exit.
        if servers:
            await servers[0].wait_closed()
