import asyncio
import contextlib
import os
from pathlib import Path
import tempfile
import unittest

from xsiar import generate_signing_key

from mogra import native, sam
from mogra.proxy import relay
from mogra.site import identity


class NativeSite(unittest.IsolatedAsyncioTestCase):
    async def run_exchange(self, wrong_pin=False):
        signer = generate_signing_key()
        locator = native.label(os.urandom(32))
        host = f"{native.label(signer.public_key().fingerprint())}.{locator}.xsmog"
        result = asyncio.get_running_loop().create_future()
        request = os.urandom(16000)
        response = os.urandom(32000)

        async def site(reader, writer):
            try:
                channel = await native.publisher(reader, writer, host, signer, 80)
                await channel.send(b"READY")
                self.assertEqual(await channel.receive(), request)
                await channel.send(response)
                self.assertEqual(await channel.receive(), b"F")
                result.set_result(True)
            except (EOFError, OSError) as exc:
                result.set_result(False)
            except Exception as exc:
                result.set_exception(exc)
            finally:
                writer.close()

        server = await asyncio.start_server(site, "127.0.0.1", 0)
        async with server:
            reader, writer = await asyncio.open_connection(*server.sockets[0].getsockname())
            try:
                if wrong_pin:
                    false_site = native.label(os.urandom(32)) + "." + locator + ".xsmog"
                    with self.assertRaises(ValueError):
                        await native.visitor(reader, writer, false_site, 80)
                else:
                    channel = await native.visitor(reader, writer, host, 80)
                    await channel.send(request)
                    self.assertEqual(await channel.receive(), response)
                    await channel.send(b"F")
            finally:
                writer.close()
            self.assertEqual(await asyncio.wait_for(result, 5), not wrong_pin)

    async def test_encrypted_exchange(self):
        await self.run_exchange()

    async def test_wrong_site_identity(self):
        await self.run_exchange(True)

    async def test_no_direct_fallback(self):
        async def accept(reader, writer):
            await relay(reader, writer, Path("/no-such-socket"), {}, b"token", 1)
        server = await asyncio.start_server(accept, "127.0.0.1", 0)
        async with server:
            for host, port in ((b"old.xsmog", 80), (b"example.org", 80),
                               (b"example.org", 443), (b"bad.onion", 80)):
                r, w = await asyncio.open_connection(*server.sockets[0].getsockname())
                w.write(b"\x05\x01\x00")
                self.assertEqual(await r.readexactly(2), b"\x05\x00")
                w.write(b"\x05\x01\x00\x03" + bytes([len(host)]) + host + port.to_bytes(2,"big"))
                self.assertNotEqual((await r.readexactly(10))[1], 0)
                w.close()
                await w.wait_closed()


if __name__ == "__main__":
    unittest.main()
