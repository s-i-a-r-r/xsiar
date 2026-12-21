"""Publish a loopback origin using a persistent site identity and fresh transport keys."""

import asyncio
import base64
import fcntl
import json
import os
from pathlib import Path
import secrets

from xsiar import generate_signing_key
from xsiar.files import read, write
from xsiar.keystore import lock, unlock
from xsiar.sign import HybridSigningKey

from . import native, sam
from .profile import check


def state_root():
    parent = Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local/state")
    root = parent / "mogra"
    root.mkdir(parents=True, mode=0o700, exist_ok=True)
    safe_dir(root)
    return root


def safe_dir(path):
    info = path.lstat()
    check(not path.is_symlink() and path.is_dir() and info.st_uid == os.getuid()
          and info.st_mode & 0o077 == 0, "MOGRA needs a private, user-owned state directory")


async def identity(path, sam_port):
    if not path.exists():
        async with sam.connection(sam_port) as (reader, writer):
            fields = await sam.command(reader, writer, "DEST GENERATE SIGNATURE_TYPE=7", "DEST REPLY")
        # The local unattended service account is the trust boundary for saved private material.
        phrase = secrets.token_urlsafe(48)
        signer = generate_signing_key()
        raw = json.dumps({"public": fields["PUB"], "destination": fields["PRIV"], "unlock": phrase,
                          "signer": base64.b64encode(lock(signer, phrase)).decode()}).encode()
        write(path, raw)
    data = json.loads(read(path, limit=32768, private=True))
    signer = unlock(base64.b64decode(data["signer"], validate=True), data["unlock"])
    check(isinstance(signer, HybridSigningKey), "Invalid site identity")
    host = f'{native.label(signer.public_key().fingerprint())}.{sam.dest_hash(data["public"])}.xsmog'
    return host, data["destination"], signer


async def serve_site(room, site_name, sam_port, origin_port, site_port):
    folder = state_root() / room
    folder.mkdir(mode=0o700, exist_ok=True)
    safe_dir(folder)
    sessions = set()
    async def handle(ctx, reader, writer, host, signer):
        origin = None
        try:
            async with asyncio.timeout(30):
                channel = await native.publisher(reader, writer, host, signer, site_port)
                local, origin = await asyncio.open_connection("127.0.0.1", origin_port)
                await channel.send(b"READY")
            await channel.bridge(local, origin)
        except (ValueError, EOFError, TimeoutError, OSError, ExceptionGroup):
            pass
        finally:
            if origin:
                origin.close()
            await ctx.__aexit__(None, None, None)

    with (folder / (site_name + ".lock")).open("a") as guard:
        fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
        async with asyncio.timeout(20):
            host, key, signer = await identity(folder / (site_name + ".json"), sam_port)
        try:
            async with sam.session(sam_port, key) as sid:
                print(f"MOGRA site {host} on port {site_port}", flush=True)
                while True:
                    ctx = sam.connection(sam_port)
                    reader, writer = await ctx.__aenter__()
                    handed_off = False
                    try:
                        await sam.command(reader, writer, f"STREAM ACCEPT ID={sid} SILENT=false", "STREAM STATUS")
                        peer = (await sam.line(reader)).split()
                        check(bool(peer), "I2P stream closed")
                        sam.dest_hash(peer[0])
                        if len(sessions) < 32:
                            task = asyncio.create_task(handle(ctx, reader, writer, host, signer))
                            sessions.add(task)
                            task.add_done_callback(sessions.discard)
                            handed_off = True
                    finally:
                        if not handed_off:
                            await ctx.__aexit__(None, None, None)
        finally:
            for task in sessions:
                task.cancel()
            await asyncio.gather(*sessions, return_exceptions=True)
