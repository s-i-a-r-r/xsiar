"""WebAuthn PRF-derived identities. No secret is serialized."""

from collections.abc import Callable
from hashlib import sha256
from secrets import compare_digest, token_bytes

from .errors import require
from .kdf import derive
from .keys import HybridPrivateKey
from .memory import temporary
from .suites import Suite

Provider = Callable[[bytes | None, bytes], tuple[bytes, bytes, int]]
RP = b"localhost"
MAGIC = b"XS-PRF03" + RP


class _Derived(HybridPrivateKey):
    """Transient private key rejected by the software keystore."""

    __slots__ = ()


def _request(
    provider: Provider, key_id: bytes, cid: bytes | None, bound: bool
) -> tuple[bytes, HybridPrivateKey]:
    """Require UP and UV on each use. Trust the local client to report authenticator data."""
    credential, prf, flags = provider(cid, sha256(b"XSIAR/v3/passkey-salt" + key_id).digest())
    require(1 <= len(credential) <= 1023 and (cid is None or compare_digest(cid, credential)))
    require(flags & 5 == 5 and not (bound and flags & 8) and len(prf) == 32 and prf != bytes(32))
    with temporary() as work:
        seed = derive(prf, key_id, b"keygen", work, 96)
        return credential, _Derived._from_seed(seed)


def enroll(
    provider: Provider, *, device_bound_only: bool = False, suite: Suite = Suite.DEFAULT
) -> tuple[bytes, HybridPrivateKey]:
    """Create a public descriptor. It cannot recreate a deleted credential."""
    key_id = token_bytes(16)
    cid, key = _request(provider, key_id, None, device_bound_only)
    return MAGIC + suite.wire() + bytes(
        [device_bound_only]
    ) + key_id + key.export_public() + cid, key


def derive_key(
    descriptor: bytes, provider: Provider, *, device_bound_only: bool = False
) -> HybridPrivateKey:
    """Check the credential and rederived public key. Does not authenticate a remote account."""
    require(
        1637 <= len(descriptor) <= 2659
        and descriptor.startswith(MAGIC)
        and descriptor[19] in (0, 1)
    )
    Suite.read(descriptor[17:19])
    _, key = _request(
        provider, descriptor[20:36], descriptor[1636:], bool(descriptor[19]) or device_bound_only
    )
    require(compare_digest(key.export_public(), descriptor[36:1636]))
    return key
