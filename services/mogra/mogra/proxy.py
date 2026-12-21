"""SOCKS5 CONNECT adapter. All outbound streams use a private SSH forwarding socket."""

import asyncio
import contextlib
import hmac

from .profile import name, onion

REPLY = b"\x05\x00\x00\x01" + bytes(6)


async def address(reader, kind):
    if kind == 1:
        return await reader.readexactly(4)
    if kind == 4:
        return await reader.readexactly(16)
    if kind == 3:
        length = await reader.readexactly(1)
        if not length[0]:
            raise ValueError("Empty hostname")
        return length + await reader.readexactly(length[0])
    raise ValueError("Unknown address type")


def route(kind, raw, sites):
    if kind != 3:
        return "web", raw
    host = name(raw[1:].decode("ascii"))
    if host in ("onion", "xsmog"):
        raise ValueError("Missing site name")
    if host.endswith(".xsmog"):
        host = sites[host]
    if host.endswith(".onion"):
        encoded = onion(host).encode("ascii")
        return "tor", bytes([len(encoded)]) + encoded
    encoded = host.encode("ascii")
    return "web", bytes([len(encoded)]) + encoded


async def copy(reader, writer):
    while data := await reader.read(65536):
        writer.write(data)
        await writer.drain()
    if writer.can_write_eof():
        writer.write_eof()
        await writer.drain()


async def relay(client, reply, directory, sites, tor_token, sam_port=None):
    remote = None
    tunnel = contextlib.AsyncExitStack()
    native_channel = None
    negotiated = False
    established = False
    require_tls = False
    try:
        async with asyncio.timeout(25):
            version, count = await client.readexactly(2)
            if version != 5 or not count:
                return
            if 0 not in await client.readexactly(count):
                reply.write(b"\x05\xff")
                await reply.drain()
                return
            reply.write(b"\x05\x00")
            await reply.drain()
            negotiated = True
            ver, command, reserved, kind = await client.readexactly(4)
            if (ver, reserved) != (5, 0) or command != 1:
                reply.write(b"\x05\x07" + REPLY[2:])
                await reply.drain()
                return
            raw_dest = await address(client, kind)
            port = await client.readexactly(2)
            if port == bytes(2):
                raise ValueError("Invalid port")
        async with asyncio.timeout(180 if sam_port else 25):
            host = name(raw_dest[1:].decode("ascii")) if kind == 3 else ""
            if sam_port and (host == "xsmog" or host.endswith(".xsmog")):
                from . import native, sam

                _, locator = native.site_parts(host)
                upstream, remote = await tunnel.enter_async_context(sam.connect(sam_port, locator))
                native_channel = await native.visitor(upstream, remote, host, int.from_bytes(port, "big"))
                result = 0
            else:
                backend, dest = route(kind, raw_dest, sites)
                if sam_port:
                    require_tls = backend == "web"
                    if require_tls and port != b"\x01\xbb":
                        raise ValueError("Use HTTPS on port 443 for a public site")
                    backend = "tor"
                upstream, remote = await asyncio.open_unix_connection(directory / backend)
                method = 2 if backend == "tor" else 0
                remote.write(bytes([5, 1, method]))
                await remote.drain()
                if await upstream.readexactly(2) != bytes([5, method]):
                    raise ValueError("Upstream authentication failed")
                if method == 2:
                    # Opaque room credentials for Tor's IsolateSOCKSAuth.
                    token = (hmac.digest(tor_token, bytes([kind]) + dest, "sha256").hex().encode()
                             if sam_port else tor_token)
                    remote.write(b"\x01\x05mogra" + bytes([len(token)]) + token)
                    await remote.drain()
                    if await upstream.readexactly(2) != b"\x01\x00":
                        raise ValueError("Tor room isolation negotiation failed")
                remote.write(bytes([5, 1, 0, kind]) + dest + port)
                await remote.drain()
                ver, result, reserved, kind = await upstream.readexactly(4)
                if (ver, reserved) != (5, 0):
                    raise ValueError("Unexpected upstream reply")
                await address(upstream, kind)
                await upstream.readexactly(2)
            reply.write(bytes([5, result]) + REPLY[2:])
            await reply.drain()
            if result:
                return
            established = True
        if require_tls:
            # A port number alone cannot prevent accidental plaintext on the public route.
            async with asyncio.timeout(20):
                first = await client.readexactly(6)
                if not (first[0] == 22 and first[1] == 3 and first[2] in (1, 2, 3)
                        and 1 <= int.from_bytes(first[3:5], "big") <= 16384 and first[5] == 1):
                    return
                remote.write(first)
                await remote.drain()
        if native_channel:
            await native_channel.bridge(client, reply)
            return
        async with asyncio.TaskGroup() as streams:
            streams.create_task(copy(client, remote))
            streams.create_task(copy(upstream, reply))
    except (OSError, ValueError, KeyError, EOFError, TimeoutError, ExceptionGroup):
        if negotiated and not established:
            with contextlib.suppress(OSError):
                reply.write(b"\x05\x01" + REPLY[2:])
                await reply.drain()
    finally:
        await tunnel.aclose()
        if remote:
            remote.close()
        reply.close()
