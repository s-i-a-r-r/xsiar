"""Bounded SAM 3.1 streaming client for a loopback i2pd router."""

import asyncio
import base64
import hashlib
import secrets
from contextlib import asynccontextmanager

from .native import label
from .profile import check


async def line(reader):
    data = await reader.readuntil(b"\n")
    check(len(data) <= 10000, "Oversized SAM response")
    return data.rstrip(b"\r\n").decode("ascii")


async def command(reader, writer, request, expected):
    writer.write(request.encode("ascii") + b"\n")
    await writer.drain()
    parts = (await line(reader)).split()
    check(parts[:2] == expected.split(), "Unexpected I2P router response")
    fields = dict(x.split("=", 1) for x in parts[2:] if "=" in x)
    check(fields.get("RESULT", "OK" if expected == "DEST REPLY" else "") == "OK",
          "I2P destination or tunnels unavailable")
    return fields


def dest_hash(public):
    raw = base64.b64decode(public, altchars=b"-~", validate=True)
    check(387 <= len(raw) <= 4096, "Invalid I2P destination")
    return label(hashlib.sha256(raw).digest())


@asynccontextmanager
async def connection(port):
    reader, writer = await asyncio.open_connection("127.0.0.1", port, limit=12000)
    try:
        result = await command(reader, writer, "HELLO VERSION MIN=3.1 MAX=3.1", "HELLO REPLY")
        check(result.get("VERSION") == "3.1", "SAM 3.1 required")
        yield reader, writer
    finally:
        writer.close()


@asynccontextmanager
async def session(port, destination="TRANSIENT"):
    sid = "mogra" + secrets.token_hex(12)
    async with connection(port) as (reader, writer):
        await command(reader, writer,
                      f"SESSION CREATE STYLE=STREAM ID={sid} DESTINATION={destination} "
                      "SIGNATURE_TYPE=7 i2cp.leaseSetEncType=4 inbound.length=3 outbound.length=3",
                      "SESSION STATUS")
        yield sid


@asynccontextmanager
async def connect(port, locator):
    # A fresh destination per connection prevents a shared visitor address across publishers.
    async with session(port) as sid, connection(port) as (reader, writer):
        public = (await command(reader, writer, f"NAMING LOOKUP NAME={locator}.b32.i2p",
                                "NAMING REPLY"))["VALUE"]
        check(dest_hash(public) == locator, "Unverified I2P destination")
        await command(reader, writer, f"STREAM CONNECT ID={sid} DESTINATION={public} SILENT=false",
                      "STREAM STATUS")
        yield reader, writer
