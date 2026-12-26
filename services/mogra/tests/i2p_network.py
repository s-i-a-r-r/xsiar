"""Run the native MOGRA data path on separate routers in a loopback-only I2P network."""

import asyncio
import base64
import hashlib
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile

from mogra.proxy import relay
from mogra.site import identity, serve_site, state_root


async def exercise():
    room = "ci-" + secrets.token_hex(4)
    folder = state_root() / room
    folder.mkdir(mode=0o700)
    host, _, _ = await identity(folder / "site.json", 22100)
    body = secrets.token_hex(18000).encode()

    async def origin(reader, writer):
        req = await reader.readuntil(b"\r\n\r\n")
        if b"GET /demo HTTP/1.1" in req and host.encode() in req:
            writer.write(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: "
                         + str(len(body)).encode() + b"\r\n\r\n" + body)
            await writer.drain()
        writer.close()

    async def proxy(reader, writer):
        # The Tor socket directory does not exist in this test.
        await relay(reader, writer, Path("/mogra-no-tor"), {}, b"ci", 22101)

    origin_server = await asyncio.start_server(origin, "127.0.0.1", 0)
    proxy_server = await asyncio.start_server(proxy, "127.0.0.1", 0)
    async with origin_server, proxy_server:
        task = asyncio.create_task(serve_site(room, "site", 22100, origin_server.sockets[0].getsockname()[1], 80))
        try:
            await asyncio.sleep(8)
            for attempt in range(4):
                if task.done():
                    await task
                port = proxy_server.sockets[0].getsockname()[1]
                curl = await asyncio.create_subprocess_exec("curl", "-fsS", "--max-time", "100",
                           "--noproxy", "", "--proxy", f"socks5h://127.0.0.1:{port}",
                           f"http://{host}/demo", stdout=asyncio.subprocess.PIPE)
                data, _ = await curl.communicate()
                if curl.returncode == 0 and data == body:
                    print("Fetched a 36 kB page through separate real I2P routers with native XSIAR framing.", flush=True)
                    return
                await asyncio.sleep(3)
            raise RuntimeError("Native site did not return the expected page")
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)


def main():
    root = Path.home() / ".i2pd"
    root.mkdir(mode=0o700, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="mogra-test-", dir=root) as work:
        root = Path(work)
        folders = [root / str(i) for i in range(7)]
        archive = root / "peers.zip"
        processes = []

        def stop():
            for proc in processes:
                proc.terminate()
            for proc in processes:
                try:
                    proc.wait(6)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
            processes.clear()

        # Refuse to run outside the isolated CI network namespace.
        if set(os.listdir("/sys/class/net")) != {"lo"}:
            raise RuntimeError("This fixture requires a loopback-only network namespace")

        def start():
            for i, folder in enumerate(folders):
                folder.mkdir(exist_ok=True)
                ip = f"45.{i + 1}.23.1"
                opts = [shutil.which("i2pd"), f"--datadir={folder}", "--conf=/dev/null", "--tunconf=/dev/null",
                        f"--tunnelsdir={folder}/empty", "--netid=97", "--nat=false", "--ipv6=false",
                        "--reservedrange=false", f"--host={ip}", f"--address4={ip}", f"--port={23100+i}",
                        "--ntcp2.enabled=true", "--ssu2.enabled=false", "--floodfill=true", "--upnp.enabled=false",
                        "--http.enabled=false", "--httpproxy.enabled=false", "--socksproxy.enabled=false",
                        "--sam.enabled=true", f"--sam.port={22100+i}", f"--sam.portudp={24100+i}",
                        "--sam.address=127.0.0.1", "--reseed.threshold=0", "--reseed.urls=",
                        "--daemon=false", "--log=stdout", "--loglevel=warn"]
                if archive.exists():
                    opts += [f"--reseed.zipfile={archive}", "--reseed.threshold=7"]
                config = folder / "i2pd.conf"
                settings = [arg[2:] for arg in opts[1:] if not arg.startswith(("--datadir=", "--conf=", "--reseed.threshold=", "--reseed.urls="))]
                settings += ["reseed.urls=http://127.0.0.1:1/test", f"reseed.threshold={7 if archive.exists() else 0}"]
                (folder / "empty").mkdir(exist_ok=True)
                config.write_text("\n".join(settings) + "\n")
                opts = [opts[0], f"--datadir={folder}", f"--conf={config}"]
                with (folder / "ci.log").open("ab") as log:
                    processes.append(subprocess.Popen(opts, stdout=log, stderr=log))

        try:
            start()
            for _ in range(80):
                if all((f / "router.info").is_file() for f in folders):
                    break
                time.sleep(.25)
            stop()
            with zipfile.ZipFile(archive, "w") as output:
                for folder in folders:
                    info = (folder / "router.info").read_bytes()
                    size = 387 + int.from_bytes(info[385:387], "big")
                    digest = base64.b64encode(hashlib.sha256(info[:size]).digest(), altchars=b"-~").decode()
                    output.writestr("routerInfo-" + digest + ".dat", info)
            start()
            time.sleep(6)
            asyncio.run(asyncio.wait_for(exercise(), 290))
        except BaseException:
            for folder in folders[:2]:
                log = (folder / "ci.log").read_text(errors="replace")
                print(log[:3000], log[-1500:], file=sys.stderr)
            raise
        finally:
            stop()


if __name__ == "__main__":
    main()
