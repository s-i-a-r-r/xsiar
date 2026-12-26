"""Use automatic-mode SOCKS dispatch and a Chutney client to reach a real v3 site."""

import asyncio
import os
from pathlib import Path
import secrets

from mogra.proxy import relay


async def main():
    body = secrets.token_bytes(80)
    async def origin(reader, writer):
        await reader.readuntil(b"\r\n\r\n")
        writer.write(b"HTTP/1.0 200 OK\r\nContent-Length: 80\r\n\r\n" + body)
        await writer.drain()
        writer.close()

    async def accept(reader, writer):
        await relay(reader, writer, Path(os.environ["MOGRA_TOR_SOCKET_DIR"]), {}, b"fixture", 1)

    service = await asyncio.start_server(origin, "127.0.0.1", 4748)
    proxy = await asyncio.start_server(accept, "127.0.0.1", 0)
    async with service, proxy:
        port = proxy.sockets[0].getsockname()[1]
        p = await asyncio.create_subprocess_exec(
            "curl", "-fsS", "--retry", "2", "--max-time", "25", "--noproxy", "", "--proxy",
            f"socks5h://127.0.0.1:{port}", f"http://{os.environ['MOGRA_TEST_ONION']}:5859/",
            stdout=asyncio.subprocess.PIPE)
        actual, _ = await p.communicate()
        if p.returncode or actual != body:
            raise RuntimeError("Automatic onion fetch failed")
        print("Automatic mode fetched a page over real Tor.")
        # A public IP with a valid HTTPS certificate keeps the test independent of exit DNS.
        p = await asyncio.create_subprocess_exec(
            "curl", "-fsS", "--retry", "2", "--max-time", "25", "--noproxy", "", "--proxy",
            f"socks5h://127.0.0.1:{port}", "https://1.1.1.1/cdn-cgi/trace",
            stdout=asyncio.subprocess.PIPE)
        actual, _ = await p.communicate()
        if p.returncode or b"ip=" not in actual:
            raise RuntimeError("Automatic public HTTPS fetch failed")
        print("Automatic mode fetched a public HTTPS page through a private Tor circuit.")


asyncio.run(main())
