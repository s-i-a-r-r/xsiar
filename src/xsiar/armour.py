"""XS-ARM01 file container. One explicit source, no recursion, never replace output."""

import os
import tempfile
from hashlib import sha256
from pathlib import Path
from secrets import compare_digest, token_bytes
from struct import Struct

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import box, hybrid, keys
from ._files import stable_input
from .errors import XsiarError

MAGIC = b"XS-ARM01"
HEADER = Struct(">8sBBQ32s")
CHUNK = 1 << 20
MAX_SIZE = (1 << 64) - 1
FAIL = "Invalid Armour file, credentials or context."


def _exact(stream, n):
    data = stream.read(n)
    if len(data) != n:
        raise XsiarError(FAIL)
    return data


def _header(src):
    """Check structure and length only. No header field is authenticated here."""
    head = _exact(src, HEADER.size)
    magic, mode, suite, size, salt = HEADER.unpack(head)
    if magic != MAGIC or mode not in (1, 2) or suite not in (1, 2) or size > MAX_SIZE:
        raise XsiarError(FAIL)
    algorithm = next(a for code, a in box.CIPHERS.values() if code == suite)
    expected = (
        HEADER.size
        + (hybrid.WRAP_SIZE if mode == 2 else 0)
        + size
        + 16 * max(1, (size + CHUNK - 1) // CHUNK)
    )
    if os.fstat(src.fileno()).st_size != expected:
        raise XsiarError(FAIL)
    return head, mode, algorithm, size, salt


def _preflight(source, output, *, writing, identity=False):
    """Avoid unnecessary prompts. The actual operation repeats all checks."""
    if output is not None and os.path.lexists(output):
        raise XsiarError("Output exists. Choose a fresh filename.")
    with stable_input(source) as src:
        if writing:
            if os.fstat(src.fileno()).st_size > MAX_SIZE:
                raise XsiarError("File length cannot be represented in the 64-bit header.")
            return
        _, mode, *_ = _header(src)
        if mode == 2 and not identity:
            raise XsiarError("Select the private .xhkey file or use --identity for this copy.")
        if mode == 1 and identity:
            raise XsiarError(
                "This copy uses a passphrase. Leave Private key empty or omit --identity."
            )


def _transfer(
    src,
    dst,
    *,
    writing,
    passphrase=None,
    recipient=None,
    seed=None,
    context=b"",
    cipher="chacha20",
):
    if not isinstance(context, bytes) or len(context) > box.MAX_CONTEXT:
        raise XsiarError("Invalid context.")
    if writing:
        if (
            seed is not None
            or (recipient is None) == (passphrase is None)
            or cipher not in box.CIPHERS
        ):
            raise XsiarError(
                "Choose one passphrase or hybrid public key and a supported cipher."
            )
        size = os.fstat(src.fileno()).st_size
        if not 0 <= size <= MAX_SIZE:
            raise XsiarError("File length cannot be represented in the 64-bit header.")
        suite, algorithm = box.CIPHERS[cipher]
        mode = 1 if recipient is None else 2
        salt = token_bytes(32)
        head = HEADER.pack(MAGIC, mode, suite, size, salt)
        if mode == 2:
            root = token_bytes(32)
            head += hybrid.wrap(recipient, root, head)
        else:
            root = keys._phrase(passphrase, salt, True)
        dst.write(head)
    else:
        head, mode, algorithm, size, salt = _header(src)
        if recipient is not None:
            raise XsiarError(FAIL)
        if mode == 2 and seed is not None and passphrase is None:
            wrapped = _exact(src, hybrid.WRAP_SIZE)
            root = hybrid.unwrap(seed, wrapped, head)
            head += wrapped
        elif mode == 1 and seed is None and passphrase is not None:
            root = keys._phrase(passphrase, salt, False)
        else:
            raise XsiarError(FAIL)
    binding = sha256(head + context).digest()
    digest = sha256()
    for i in range(max(1, (size + CHUNK - 1) // CHUNK)):
        n = min(CHUNK, size - i * CHUNK)
        idx = i.to_bytes(8, "big")
        aad = b"XS-ARM01/chunk" + binding + idx
        key = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=aad).derive(root)
        nonce = salt[:4] + idx
        if writing:
            raw = _exact(src, n)
            dst.write(algorithm(key).encrypt(nonce, raw, aad))
        else:
            try:
                raw = algorithm(key).decrypt(nonce, _exact(src, n + 16), aad)
            except InvalidTag as exc:
                raise XsiarError(FAIL) from exc
            if dst is not None:
                dst.write(raw)
        digest.update(raw)
    if src.read(1):
        raise XsiarError(FAIL)
    return size, digest.digest()


def _process(source, output, writing, expected_sha256=None, verify_with=None, **opts):
    if output is not None and os.path.lexists(output):
        raise XsiarError("Output exists. Choose a fresh filename.")
    if output is None:
        with stable_input(source) as src:
            return _transfer(src, None, writing=False, **opts)
    out = Path(output)
    handle = tempfile.NamedTemporaryFile(dir=out.parent, prefix=".xsiar-", delete=False)
    try:
        with handle, stable_input(source) as src:
            result = _transfer(src, handle, writing=writing, **opts)
            if expected_sha256 is not None and not compare_digest(result[1], expected_sha256):
                raise XsiarError(
                    "The file does not match the trusted SHA-256. No copy was saved."
                )
            handle.flush()
            os.fsync(handle.fileno())
            if verify_with is not None:
                handle.seek(0)
                restored = _transfer(
                    handle, None, writing=False, context=opts["context"], **verify_with
                )
                if restored != result:
                    raise XsiarError("Migration comparison failed. No output saved.")
        os.link(handle.name, out)
        return result
    finally:
        Path(handle.name).unlink(missing_ok=True)


def protect(
    source,
    output,
    *,
    recipient=None,
    passphrase=None,
    context=b"",
    cipher="chacha20",
    expected_sha256=None,
):
    """Protect any regular file, including a previous encrypted export."""
    if output is None:
        raise XsiarError("Choose an output file.")
    return _process(
        source,
        output,
        True,
        recipient=recipient,
        expected_sha256=expected_sha256,
        passphrase=passphrase,
        context=context,
        cipher=cipher,
    )[0]


def restore(source, output, *, seed=None, passphrase=None, context=b""):
    """Restore original bytes through a temporary file in a private directory."""
    if output is None:
        raise XsiarError("Choose an output file.")
    return _process(source, output, False, seed=seed, passphrase=passphrase, context=context)[0]


def check(source, *, seed=None, passphrase=None, context=b"", original=None):
    """Authenticate every block in memory and optionally compare with original bytes."""
    size, digest = _process(
        source, None, False, seed=seed, passphrase=passphrase, context=context
    )
    if original is not None:
        path = Path(original)
        if not path.is_file() or path.stat().st_size != size:
            raise XsiarError("Original differs.")
        other = sha256()
        with stable_input(path) as f:
            for block in iter(lambda: f.read(CHUNK), b""):
                other.update(block)
        if not compare_digest(digest, other.digest()):
            raise XsiarError("Original differs.")
    return size


def migrate_file(
    source,
    output,
    *,
    seed=None,
    passphrase=None,
    context=b"",
    cipher="chacha20",
    expected_sha256=None,
):
    """Wrap any exported file. Authenticate the staged copy and compare before publishing."""
    if output is None or (seed is None) == (passphrase is None):
        raise XsiarError("Choose an output and one destination passphrase or file identity.")
    writer = {"passphrase": passphrase} if seed is None else {"recipient": hybrid.public(seed)}
    reader = {"passphrase": passphrase} if seed is None else {"seed": seed}
    return _process(
        source,
        output,
        True,
        expected_sha256=expected_sha256,
        verify_with=reader,
        context=context,
        cipher=cipher,
        **writer,
    )[0]
