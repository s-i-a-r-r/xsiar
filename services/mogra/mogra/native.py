"""MOGRA/1 site authentication and bounded streams of standard XSIAR records."""

import asyncio
import base64
import hashlib
import secrets

from xsiar import decrypt_record, encrypt_record, generate_keypair, generate_signing_key
from xsiar.keys import HybridPublicKey
from xsiar.sign import HybridVerifyKey, SIG_LEN

from .profile import check

MAGIC = b"MOGRA/site/1\0"
HELLO = 32 + 1984 + 2 * 1600
CHUNK = 32768
MAX_PACKET = 65536


def label(raw):
    return base64.b32encode(raw).decode().lower().rstrip("=")


def site_parts(host):
    parts = host.split(".")
    check(len(parts) == 3 and parts[-1] == "xsmog", "Expected a MOGRA site address")
    for item in parts[:2]:
        check(len(item) == 52, "Invalid MOGRA site address")
        decoded = base64.b32decode(item.upper() + "====")
        check(item == label(decoded) and len(decoded) == 32, "Invalid MOGRA site address")
    return parts[0], parts[1]


class Channel:
    def __init__(self, reader, writer, client):
        self.reader, self.writer = reader, writer
        self.local_role = b"C" if client else b"S"
        self.peer_role = b"S" if client else b"C"
        self.keys = [generate_keypair(), generate_keypair()]
        self.signer = generate_signing_key()
        self.hello = (secrets.token_bytes(32) + self.signer.export_public()
                      + b"".join(k.export_public() for k in self.keys))
        self.sent = self.received = 0

    def bind(self, peer, transcript):
        self.peer_signer = HybridVerifyKey.load(peer[32:2016])
        self.peer_keys = [HybridPublicKey.load(peer[2016:3616]), HybridPublicKey.load(peer[3616:])]
        self.context = MAGIC + hashlib.sha256(transcript).digest()

    async def send(self, data):
        ctx = self.context + self.local_role + self.sent.to_bytes(8, "big")
        packet = encrypt_record(data, self.peer_keys, context=ctx, signer=self.signer)
        self.writer.write(len(packet).to_bytes(4, "big") + packet)
        await self.writer.drain()
        self.sent += 1

    async def receive(self):
        n = int.from_bytes(await self.reader.readexactly(4), "big")
        check(0 < n <= MAX_PACKET, "Invalid record length")
        ctx = self.context + self.peer_role + self.received.to_bytes(8, "big")
        data = decrypt_record(await self.reader.readexactly(n), self.keys,
                              context=ctx, trusted_signers=[self.peer_signer])
        self.received += 1
        return data

    async def bridge(self, plain_in, plain_out):
        async def outgoing():
            while block := await plain_in.read(CHUNK):
                await self.send(b"D" + block)
            await self.send(b"F")

        async def incoming():
            while True:
                msg = await self.receive()
                if msg == b"F":
                    if plain_out.can_write_eof():
                        plain_out.write_eof()
                        await plain_out.drain()
                    return
                check(msg[:1] == b"D" and 1 < len(msg) <= CHUNK + 1, "Invalid data record")
                plain_out.write(msg[1:])
                await plain_out.drain()

        async with asyncio.TaskGroup() as group:
            group.create_task(outgoing())
            group.create_task(incoming())


async def visitor(reader, writer, host, port):
    pin, _ = site_parts(host)
    channel = Channel(reader, writer, True)
    prefix = MAGIC + host.encode() + b"\0" + port.to_bytes(2, "big")
    writer.write(MAGIC + port.to_bytes(2, "big") + channel.hello)
    await writer.drain()
    server = await reader.readexactly(HELLO)
    identity = HybridVerifyKey.load(await reader.readexactly(1984))
    check(secrets.compare_digest(label(identity.fingerprint()), pin), "Site identity mismatch")
    transcript = prefix + channel.hello + server
    identity.verify(await reader.readexactly(SIG_LEN), transcript)
    channel.bind(server, transcript)
    await channel.send(b"OPEN")
    check(await channel.receive() == b"READY", "Site unavailable")
    return channel


async def publisher(reader, writer, host, signer, site_port):
    check(await reader.readexactly(len(MAGIC)) == MAGIC, "Unknown site protocol")
    port = await reader.readexactly(2)
    check(int.from_bytes(port, "big") == site_port, "Unknown site port")
    peer = await reader.readexactly(HELLO)
    channel = Channel(reader, writer, False)
    transcript = MAGIC + host.encode() + b"\0" + port + peer + channel.hello
    writer.write(channel.hello + signer.export_public() + signer.sign(transcript))
    await writer.drain()
    channel.bind(peer, transcript)
    check(await channel.receive() == b"OPEN", "Invalid site request")
    return channel
