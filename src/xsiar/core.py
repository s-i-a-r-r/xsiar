"""Signed reference API. Application trust and persistent storage are external."""

import warnings
from collections.abc import Sequence
from hashlib import sha256, sha512
from secrets import compare_digest, token_bytes

from cryptography.exceptions import InvalidTag

from . import kem, sign
from .aead import LIMIT, cipher, pad_data, unpad
from .errors import fail, require
from .format import MAGIC, PADDED, RECORD, SIGNED, Frame, HeaderInfo, parse, parse_start
from .kdf import schedule
from .keys import HybridPrivateKey, HybridPublicKey
from .keystore import factor, params
from .memory import Buffers, temporary
from .sign import HybridSigningKey, HybridVerifyKey
from .suites import Suite


def _context(context: bytes | None, record: bool = False) -> bytes:
    """Bound public context. Caller must construct unambiguous record identities."""
    c = b"" if context is None else context
    require(isinstance(c, bytes) and int(record) <= len(c) <= 65536)
    return c


def _unsigned(allow: bool) -> None:
    """Enforce explicit consent. This mode provides no sender authentication."""
    require(allow is True)
    warnings.warn(
        "UNSIGNED XSIAR PACKET. Sender identity is not verified.", RuntimeWarning, stacklevel=3
    )


def _prepare(
    recipients: Sequence[HybridPublicKey],
    signer: HybridSigningKey | None,
    suite: Suite,
    flags: int,
    length: int,
    allow_unsigned: bool,
    passphrase: str | None,
    out: Buffers,
) -> tuple[Frame, bytearray]:
    """Derive a fresh key from all recipients. Does not validate external trust policy."""
    require(isinstance(suite, Suite) and 2 <= len(recipients) <= 32)
    if signer is None:
        _unsigned(allow_unsigned)
    else:
        flags |= SIGNED
    p = params() if passphrase is not None else b""
    if p:
        flags |= 8
    ids = {pk.fingerprint(suite): pk for pk in recipients}
    require(len(ids) == len(recipients))
    fps = tuple(sorted(ids))
    prefix = (
        MAGIC
        + suite.wire()
        + bytes((flags, len(fps)))
        + token_bytes(12)
        + (signer.public_key().fingerprint() if signer else bytes(32))
        + p
    )
    with temporary() as work:
        exchanges = [kem.encapsulate(ids[fp], prefix, work) for fp in fps]
        header = prefix + b"".join(fp + ct for fp, (ct, _) in zip(fps, exchanges, strict=True))
        key, commit = schedule(
            [s for _, s in exchanges], fps, header, out, factor(passphrase, p, work, True)
        )
    return parse_start(header + commit + length.to_bytes(8, "big"), stream=bool(flags & 2)), key


def _statement(start: bytes, body: bytes, context: bytes) -> bytes:
    """Bind the frame, payload and context. Does not verify a signature."""
    state = sha512(start)
    state.update(body)
    state.update(sha256(context).digest())
    return b"XSIAR/v3/sig" + state.digest()


def _check(
    f: Frame, sig: bytes, trust: Sequence[HybridVerifyKey], statement: bytes, allow: bool
) -> None:
    """Authenticate before recipient processing. Does not assert the payload can open."""
    if f.info.flags & SIGNED:
        sign.check(list(trust), f.info.signer_fp, sig, statement)
    else:
        _unsigned(allow)


def _open_key(
    f: Frame, keys: Sequence[HybridPrivateKey], passphrase: str | None, out: Buffers
) -> bytearray:
    """Require every distinct key and commitment. No AEAD or fallback is attempted."""
    info = f.info
    require(len(keys) == info.recipient_count)
    by_id = {k.public_key().fingerprint(info.suite): k for k in keys}
    require(tuple(sorted(by_id)) == info.fingerprints)
    with temporary() as work:
        secrets = [
            kem.decapsulate(by_id[fp], f.prefix, ct, work)
            for fp, ct in zip(info.fingerprints, f.exchanges, strict=True)
        ]
        return _committed(f, secrets, passphrase, out)


def _committed(
    f: Frame, secrets: list[bytearray], passphrase: str | None, out: Buffers
) -> bytearray:
    """Bind all contributions to the signed header. Does not decrypt."""
    with temporary() as work:
        key, commit = schedule(
            secrets, f.info.fingerprints, f.header, out, factor(passphrase, f.prefix[57:], work)
        )
    require(compare_digest(commit, f.commitment))
    return key


def _seal(
    data: bytes,
    recipients: Sequence[HybridPublicKey],
    signer: HybridSigningKey | None,
    suite: Suite,
    context: bytes | None,
    pad: bool,
    allow_unsigned: bool,
    record: bool,
    passphrase: str | None,
) -> bytes:
    """Authenticate one profile. Does not manage key lifetimes."""
    require(isinstance(data, bytes) and len(data) <= LIMIT)
    c = _context(context, record)
    inner = pad_data(data) if pad else data
    with temporary() as active:
        f, key = _prepare(
            recipients,
            signer,
            suite,
            (PADDED if pad else 0) | (RECORD if record else 0),
            len(inner) + 16,
            allow_unsigned,
            passphrase,
            active,
        )
        body = cipher(suite, key).encrypt(f.info.nonce, inner, f.header + c)
    sig = signer.sign(_statement(f.start, body, c)) if signer else b""
    return f.start + body + len(sig).to_bytes(2, "big") + sig


def encrypt(
    data: bytes,
    recipients: Sequence[HybridPublicKey],
    *,
    signer: HybridSigningKey | None = None,
    suite: Suite = Suite.DEFAULT,
    context: bytes | None = None,
    pad: bool = True,
    allow_unsigned: bool = False,
    passphrase: str | None = None,
) -> bytes:
    """Seal to all public keys. Trust their source independently."""
    return _seal(data, recipients, signer, suite, context, pad, allow_unsigned, False, passphrase)


def encrypt_record(
    data: bytes,
    recipients: Sequence[HybridPublicKey],
    *,
    context: bytes,
    signer: HybridSigningKey,
    suite: Suite = Suite.DEFAULT,
    pad: bool = True,
    passphrase: str | None = None,
) -> bytes:
    """Bind a field to a nonempty external identity. Does not prevent database rollback."""
    return _seal(data, recipients, signer, suite, context, pad, False, True, passphrase)


def inspect(packet: bytes) -> HeaderInfo:
    """Read untrusted metadata. Does not authenticate, decrypt or fetch keys."""
    return parse(packet)[0].info


def verify(
    packet: bytes,
    trusted_signers: Sequence[HybridVerifyKey],
    *,
    context: bytes | None = None,
    allow_unsigned: bool = False,
) -> HeaderInfo:
    """Check sender signatures without decrypting. Unsigned opt-in checks framing only."""
    f, body, sig = parse(packet)
    c = _context(context, bool(f.info.flags & RECORD))
    _check(f, sig, trusted_signers, _statement(f.start, body, c), allow_unsigned)
    return f.info


def _payload(f: Frame, key: bytearray, body: bytes, c: bytes) -> bytes:
    """Release authenticated plaintext only. The caller checks signatures and commitment."""
    try:
        raw = cipher(f.info.suite, key).decrypt(f.info.nonce, body, f.header + c)
    except (InvalidTag, ValueError):
        fail()
    return unpad(raw) if f.info.flags & PADDED else raw


def _decrypt(
    packet: bytes,
    keys: Sequence[HybridPrivateKey],
    trust: Sequence[HybridVerifyKey],
    context: bytes | None,
    allow: bool,
    record: bool,
    passphrase: str | None,
) -> bytes:
    """Validate the selected profile. Does not hide local device interactions."""
    try:
        f, body, sig = parse(packet)
        c = _context(context, record)
        _check(f, sig, trust, _statement(f.start, body, c), allow)
        require(bool(f.info.flags & RECORD) == record)
        with temporary() as active:
            return _payload(f, _open_key(f, keys, passphrase, active), body, c)
    except (AttributeError, ValueError, TypeError):
        fail()


def decrypt(
    packet: bytes,
    keys: Sequence[HybridPrivateKey],
    *,
    trusted_signers: Sequence[HybridVerifyKey],
    context: bytes | None = None,
    allow_unsigned: bool = False,
    passphrase: str | None = None,
) -> bytes:
    """Open only with every key. Does not accept records or infer a trusted signer."""
    return _decrypt(packet, keys, trusted_signers, context, allow_unsigned, False, passphrase)


def decrypt_record(
    packet: bytes,
    keys: Sequence[HybridPrivateKey],
    *,
    trusted_signers: Sequence[HybridVerifyKey],
    context: bytes,
    passphrase: str | None = None,
) -> bytes:
    """Authenticate an expected record. Does not infer tenant or version."""
    return _decrypt(packet, keys, trusted_signers, context, False, True, passphrase)
