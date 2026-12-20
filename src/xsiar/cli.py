"""Local operations. No server, backup service or command-line passwords."""

import argparse
import getpass
import os
import platform
import sys
import warnings
from collections.abc import Callable
from contextvars import ContextVar
from datetime import UTC, datetime
from functools import partial
from hashlib import new as new_hash
from pathlib import Path
from secrets import compare_digest
from shutil import copyfileobj
from tempfile import TemporaryFile
from time import time
from typing import BinaryIO, Never

from . import api as core
from . import generator, keystore, legacy, migration, passkeys, stream, vault
from .aead import LIMIT, padded_size
from .contributions import combine_contributions, contribute
from .errors import XsiarError, fail, require
from .files import output, read, source, write
from .format import FACTOR, MAX_OVERHEAD, STREAM, HeaderInfo
from .keys import HybridPrivateKey, HybridPublicKey, generate_keypair
from .lifecycle import DURATIONS, Bundle, expiry, issue, read_bundle, revocations, revoke
from .memory import check_cleanup
from .sign import HybridSigningKey, HybridVerifyKey, generate_signing_key
from .suites import Suite

NOTICE = "No recovery. Every recipient key and any extra passphrase are required. Losing one permanently loses the data."
Arg = argparse.Namespace
METHODS = ("browser", "browser-bound", "fido2", "fido2-bound", "nfc", "nfc-bound", "software")


_dialog: ContextVar[Callable[[str], str] | None] = ContextVar("dialog", default=None)
_report: ContextVar[Callable[[str], None] | None] = ContextVar("report", default=None)


def _digest(src: BinaryIO, algorithm: str) -> bytes:
    """Read bounded chunks from the current position. Does not establish trust."""
    require(algorithm in ("sha256", "sha512", "sha3_256", "sha3_512"))
    h = new_hash(algorithm)
    while block := src.read(65536):
        h.update(block)
    return h.digest()


def _say(*values: object, file: object = None) -> None:
    """Route public status to the current UI. Never receive private keys."""
    callback = _report.get()
    if callback:
        callback(" ".join(str(v) for v in values))
    else:
        if file is not None:
            print(*values, file=sys.stderr)
        else:
            print(*values)


def interact(argv: list[str], prompt: Callable[[str], str], report: Callable[[str], None]) -> None:
    """Run a local desktop command with isolated prompts. Caller manages UI consent."""
    a = parser().parse_args(argv)
    token = _dialog.set(prompt)
    sink = _report.set(report)
    try:
        _run(a)
    finally:
        _dialog.reset(token)
        _report.reset(sink)


class Parser(argparse.ArgumentParser):
    def error(self, message: str) -> Never:
        """Hide supplied values in usage errors. Cannot hide the process command line."""
        self.exit(2, "Invalid arguments. See xsiar --help.\n")


def parser() -> Parser:
    """Expose only declared operations. No plaintext secrets on the command line."""
    root = Parser(prog="xsiar", description=NOTICE, allow_abbrev=False)
    root.add_argument("--version", action="version", version="XSIAR 0.8.1")
    sub = root.add_subparsers(dest="cmd", required=True)

    def add(name: str, *args: str) -> argparse.ArgumentParser:
        """Configure positional file names. Does not read any input."""
        p = sub.add_parser(name, allow_abbrev=False)
        for arg in args:
            p.add_argument(arg, type=Path)
        return p

    def auth(p: argparse.ArgumentParser) -> None:
        """Declare provider controls. No automatic fallback."""
        p.add_argument("--method", choices=("browser", "fido2"), default="browser")
        p.add_argument("--device-bound-only", action="store_true")
        p.add_argument("--nfc", action="store_true")

    def password(p: argparse.ArgumentParser) -> None:
        """Accept a protected file path only. File content is checked separately."""
        p.add_argument("--passphrase-file", type=Path)

    def signer(p: argparse.ArgumentParser) -> None:
        """Reference an owner signing key. Does not grant trust by name."""
        p.add_argument("--sign", type=Path, default=Path("owner"))
        p.add_argument("--sign-passphrase-file", type=Path)

    def suite(p: argparse.ArgumentParser) -> None:
        """Select an explicit suite. No downgrade negotiation."""
        p.add_argument("--suite", choices=("chacha", "aes256"), default="chacha")

    g = add("password")
    count = g.add_mutually_exclusive_group()
    count.add_argument("--length", type=int, help="15 to 1024 characters. Default 48.")
    count.add_argument("--words", type=int, help="8 to 64 random words")
    g.add_argument("--separator", choices=tuple(generator.SEPARATORS))
    g.add_argument("--groups", nargs="+", choices=tuple(generator.GROUPS))
    g = add("enroll-group", "directory")
    suite(g)
    signer(g)
    g.add_argument(
        "--member",
        action="append",
        help="Repeat METHOD@EXPIRY per holder. Default is three browser passkeys. Methods include "
        + ", ".join(METHODS),
    )
    for name in ("gui", "demo", "system"):
        add(name)
    sub.add_parser("memory-check", help="Verify automatic cleanup of a disposable secret buffer.")
    add("hash", "packet").add_argument(
        "--algorithm", choices=["sha256", "sha512", "sha3_256", "sha3_512"], default="sha256"
    )
    g = add("sign", "packet", "out")
    signer(g)
    password(g)
    g = add("verify-signature", "packet", "signature")
    g.add_argument("--trust", type=Path, required=True)
    g = add("vault", "action", "database")
    g.add_argument("--file", type=Path)
    g.add_argument("--index", type=int)
    g.add_argument("--trust", type=Path, action="append")
    g.add_argument("--context", default="")
    password(add("sign-keygen", "name"))
    password(add("ssh-keygen", "name"))
    for name in ("keygen", "passkey-keygen", "rotate"):
        g = add(name, "name")
        signer(g)
        suite(g)
        password(g)
        auth(g)
        g.add_argument(
            "--expires", default="never", help=", ".join(DURATIONS) + " or YYYY-MM-DDTHH:MM:SSZ"
        )
        if name == "rotate":
            g.add_argument("--out", type=Path)
    for name in ("export-public", "passkey-export-public", "key-info", "passkey-check"):
        g = add(name, "name")
        if name == "passkey-check":
            auth(g)
    g = add("revoke", "name")
    signer(g)
    password(g)
    g.add_argument("--reason", default="Retired")
    g.add_argument("--revocations", type=Path, default=Path("revocations.xrv"))
    g.add_argument("--previous-list", type=Path)
    add("inspect", "packet")
    for cmd in (
        "verify",
        "seal",
        "unseal",
        "check",
        "ssh-add",
        "migrate-file",
        "rekey",
        "decapsulate-contribution",
        "combine-contributions",
    ):
        p = add(cmd, "packet", *(() if cmd in ("check", "verify", "ssh-add") else ("out",)))
        p.add_argument("--context", default="")
        if cmd == "ssh-add":
            p.add_argument("--seconds", type=int, default=300)
        if cmd == "check":
            p.add_argument("--original", type=Path)
        if cmd == "migrate-file":
            p.add_argument("--from", dest="kind", choices=migration.FORMATS, default="export")
            p.add_argument("--old-identity", type=Path)
            p.add_argument("--old-password", action="store_true")
            p.add_argument("--source-context", default="")
            p.add_argument("--digest-file", type=Path)
        if cmd not in ("seal", "migrate-file"):
            p.add_argument("--trust", type=Path, required=True, action="append")
        if cmd == "verify":
            continue
        password(p)
        if cmd != "decapsulate-contribution":
            p.add_argument("--passphrase", action="store_true")
            p.add_argument("--factor-file", type=Path)
        if cmd in (
            "unseal",
            "check",
            "ssh-add",
            "migrate-file",
            "rekey",
            "decapsulate-contribution",
            "combine-contributions",
        ):
            auth(p)
            p.add_argument(
                "--key-method",
                choices=METHODS,
                action="append",
                help="Repeat in the same order as --key for a mixed group",
            )
            p.add_argument("--key", type=Path, action="append", required=True)
        if cmd == "combine-contributions":
            p.add_argument("--contribution", type=Path, action="append", required=True)
        if cmd in ("seal", "migrate-file", "rekey", "decapsulate-contribution"):
            p.add_argument("--to", type=Path, action="append", required=True)
            p.add_argument("--owner", type=Path, action="append")
            p.add_argument("--revocations", type=Path)
        if cmd in ("seal", "migrate-file", "rekey"):
            signer(p)
            suite(p)
            for opt in ("no-padding", "allow-expired", "i-understand-no-recovery", "stream"):
                p.add_argument("--" + opt, action="store_true")
    g = add("legacy-read", "packet", "out")
    password(g)
    g.add_argument("--part", type=Path)
    g.add_argument("--key", type=Path, action="append", required=True)
    return root


def _phrase(path: Path | None, creating: bool = False, label: str = "Recipient passphrase") -> str:
    """Prompt without echo or read a bounded file. Cannot erase immutable strings."""
    if path:
        s = read(path, 16384, True).decode().removesuffix("\n").removesuffix("\r")
    else:
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            ask = _dialog.get() or getpass.getpass
            s = ask(label + " · choose a new value" if creating else label)
            if creating:
                require(s == ask("Repeat " + label.lower()))
    require(0 < len(s) <= 4096)
    return s


def _path(base: Path, ext: str) -> Path:
    """Resolve a conventional base name. Does not validate contents."""
    return base if base.suffix == ext else Path(str(base) + ext)


def _signer(a: Arg) -> HybridSigningKey:
    """Load a private signing pair. Does not authorize the owner externally."""
    k = keystore.unlock(
        read(_path(a.sign, ".xsign"), private=True),
        _phrase(a.sign_passphrase_file or a.passphrase_file, label="Signing passphrase"),
    )
    if isinstance(k, HybridSigningKey):
        return k
    fail()


def _verify_key(name: Path) -> HybridVerifyKey:
    """Load an explicitly selected trust anchor. Must be pinned out of band."""
    return HybridVerifyKey.load(read(_path(name, ".xverify")))


def _provider(a: Arg) -> passkeys.Provider:
    """Select one client only. No weaker method is substituted."""
    if a.method == "browser":
        require(not a.nfc)
        from .browser import browser_passkey

        return browser_passkey
    from .fido import fido_passkey

    return partial(fido_passkey, nfc=a.nfc)


def _pair(base: Path, private: bytes, ext: str, public: bytes, pub_ext: str) -> None:
    """Avoid replacing existing output. A process crash can leave one new file."""
    sk, pk = Path(str(base) + ext), Path(str(base) + pub_ext)
    require(not os.path.lexists(sk) and not os.path.lexists(pk))
    write(sk, private)
    try:
        write(pk, public)
    except BaseException:
        sk.unlink(missing_ok=True)
        raise


def _suite(a: Arg) -> Suite:
    """Map exact CLI choices. No automatic negotiation."""
    return Suite.AES256 if a.suite == "aes256" else Suite.CHACHA


def _new(a: Arg, owner: HybridSigningKey | None = None) -> None:
    """Create or rotate a signed recipient. Does not replace older key files."""
    signer = owner or _signer(a)
    previous = (
        read_bundle(read(_path(a.name, ".xpk")), signer.public_key()) if a.cmd == "rotate" else None
    )
    base = (a.out or Path(str(a.name) + "-next")) if previous else a.name
    device = a.cmd == "passkey-keygen" or (previous is not None and previous.kind == 2)
    suite = previous.suite if previous else _suite(a)
    require(not any(os.path.lexists(str(base) + ext) for ext in (".xsk", ".xpk")))
    if device:
        try:
            secret, key = passkeys.enroll(
                _provider(a), device_bound_only=a.device_bound_only, suite=suite
            )
        except Exception:
            _say(
                "Passkey enrollment stopped. Use a compatible verified PRF provider. No fallback.",
                file=sys.stderr,
            )
            fail()
    else:
        require(not a.device_bound_only and not a.nfc)
        key = generate_keypair()
        secret = keystore.lock(key, _phrase(a.passphrase_file, True))
    bundle = issue(
        key.public_key(),
        signer,
        base.name,
        duration=a.expires,
        kind=2 if device else 1,
        suite=suite,
        key_id=secret[20:36] if device else None,
        previous=previous,
    )
    _pair(base, len(bundle).to_bytes(2, "big") + bundle + secret, ".xsk", bundle, ".xpk")
    if owner is None:
        _say("Created signed public .xpk and private-use .xsk files.")


def _member(a: Arg, method: str) -> Arg:
    """Choose one explicit local client. Cannot attest to physical separation."""
    require(method in METHODS)
    member = Arg(**vars(a))
    member.method = "browser" if method.startswith("browser") else "fido2"
    member.nfc = method.startswith("nfc")
    member.device_bound_only = method.endswith("-bound") or getattr(a, "device_bound_only", False)
    return member


def _group(a: Arg) -> None:
    """Enroll independent holders in a fresh directory. Cannot undo external registrations."""
    specs = a.member or ["browser@never"] * 3
    require(2 <= len(specs) <= 32 and not os.path.lexists(a.directory))
    planned = []
    for index, spec in enumerate(specs, 1):
        provider, _, duration = spec.partition("@")
        member = _member(a, provider)
        member.expires = duration if "@" in spec else "never"
        expiry(member.expires, int(time()))
        member.cmd = "keygen" if provider == "software" else "passkey-keygen"
        member.name = a.directory / f"holder-{index:02d}"
        member.passphrase_file = None
        planned.append(member)
    a.passphrase_file = None
    owner = _signer(a)
    a.directory.mkdir(mode=0o700)
    try:
        for index, member in enumerate(planned, 1):
            _say(f"Create recipient {index} of {len(planned)}", file=sys.stderr)
            _new(member, owner)
    except BaseException:
        _say(
            "Enrollment incomplete. Do not use this directory. Previously created credentials may remain on your authenticator.",
            file=sys.stderr,
        )
        raise
    _say(
        f"Created {len(planned)} signed pairs. Share .xpk files only. Keep each .xsk separate. Every key is required."
    )


def _parts(path: Path) -> tuple[Bundle, bytes]:
    """Parse signed public metadata. No private key is loaded into a provider here."""
    data = read(_path(path, ".xsk"), private=True)
    n = int.from_bytes(data[:2], "big") + 2
    return read_bundle(data[2:n]), data[n:]


def _private(path: Path, a: Arg) -> tuple[HybridPrivateKey, bool]:
    """Unlock one identity and compare public halves. No individual diagnostics."""
    b, data = _parts(path)
    require(getattr(a, "expect_device", b.kind == 2) == (b.kind == 2))
    if b.kind == 2:
        require(b.key_id == data[20:36] and b.suite.wire() == data[17:19])
        key = passkeys.derive_key(data, _provider(a), device_bound_only=a.device_bound_only)
    else:
        require(b.kind == 1 and a.cmd != "passkey-check")
        candidate = keystore.unlock(data, _phrase(a.passphrase_file))
        if not isinstance(candidate, HybridPrivateKey):
            fail()
        key = candidate
    require(b.public.export_public() == key.export_public())
    return key, bool(b.until and b.until <= time())


def _keys(a: Arg) -> list[HybridPrivateKey]:
    """Process all supplied handles without attributing failures. Timing can vary."""
    require(1 <= len(a.key) <= 32)
    keys = []
    failed = False
    methods = getattr(a, "key_method", None)
    require(not methods or (len(methods) == len(a.key) and not a.nfc))
    for index, path in enumerate(a.key):
        try:
            client = a
            if methods:
                method = methods[index]
                client = _member(a, method)
                client.expect_device = method != "software"
            keys.append(_private(path, client))
        except Exception:
            failed = True
    require(not failed and len(keys) == len(a.key))
    if any(expired for _, expired in keys):
        _say("Expired key material is being used for an existing packet.", file=sys.stderr)
    return [k for k, _ in keys]


def _recipients(a: Arg, signer: HybridSigningKey | None) -> list[HybridPublicKey]:
    """Pin bundle owners and check signed policies. Snapshot freshness is external."""
    owners = [_verify_key(v) for v in a.owner or []]
    if not owners and signer:
        owners.append(signer.public_key())
    require(bool(owners) and 1 <= len(a.to) <= 32)
    revoked = frozenset[bytes]()
    if a.revocations:
        raw = read(a.revocations, 1048576)
        matches = [o for o in owners if o.fingerprint() == raw[8:40]]
        require(len(matches) == 1)
        revoked = revocations(raw, matches[0])
    result = []
    for path in a.to:
        b = read_bundle(read(_path(path, ".xpk")))
        require(any(o.fingerprint() == b.owner.fingerprint() for o in owners))
        if signer:
            require(b.suite == _suite(a))
        result.append(b.active(revoked, allow_expired=getattr(a, "allow_expired", False)))
    return result


def _factor(a: Arg, creating: bool = False) -> str | None:
    """Require an independent factor when requested. No factor stored in a packet."""
    if a.factor_file:
        return _phrase(a.factor_file)
    if a.passphrase:
        return _phrase(a.passphrase_file, creating, "Extra file passphrase")
    return None


def _notice(a: Arg) -> None:
    """Require explicit batch acknowledgement. Cannot ensure backups exist."""
    _say(NOTICE, file=sys.stderr)
    if not a.i_understand_no_recovery:
        require(sys.stdin.isatty() and input("Type YES to continue: ") == "YES")


def _seal(a: Arg, src: BinaryIO, dst: BinaryIO, phrase: str | None) -> None:
    """Seal with policy-checked public bundles. Caller stages output."""
    s = _signer(a)
    keys = _recipients(a, s)
    n = src.seek(0, 2)
    src.seek(0)
    c = a.context.encode()
    if a.stream or (n if a.no_padding else padded_size(n)) > LIMIT:
        stream.seal_stream(
            src,
            dst,
            n,
            keys,
            signer=s,
            suite=_suite(a),
            context=c,
            pad=not a.no_padding,
            passphrase=phrase,
        )
    else:
        data = src.read(n + 1)
        require(len(data) == n)
        dst.write(
            core.encrypt(
                data,
                keys,
                signer=s,
                suite=_suite(a),
                context=c,
                pad=not a.no_padding,
                passphrase=phrase,
            )
        )


def _info(f: HeaderInfo, verified: bool) -> None:
    """Report count and visible identifiers. No private-key diagnostics."""
    state = "Verified signatures" if verified else "Unverified metadata"
    cipher = "ChaCha20-Poly1305" if f.suite == Suite.CHACHA else "AES-256-GCM"
    _say(
        f"{state}. All {f.recipient_count} recipient keys required. {cipher}. Extra passphrase {'required' if f.flags & FACTOR else 'absent'}."
    )
    if _report.get() is None:
        _say("Signer", f.signer_fp.hex())


def _packet(a: Arg, src: BinaryIO, dst: BinaryIO | None) -> None:
    """Verify sender before unlocking recipients. Does not trust a packet-supplied signer."""
    first = src.read(13)
    require(len(first) == 13)
    src.seek(0)
    streaming = bool(first[11] & STREAM)
    raw = b"" if streaming else src.read(LIMIT + MAX_OVERHEAD + 1)
    if a.cmd == "inspect":
        _info(stream.inspect_stream(src) if streaming else core.inspect(raw), False)
        return
    trust = [_verify_key(v) for v in a.trust]
    c = a.context.encode()
    f = (
        stream.verify_stream(src, trust, context=c)
        if streaming
        else core.verify(raw, trust, context=c)
    )
    if a.cmd == "verify":
        _info(f, True)
        return
    if dst is None:
        fail()
    require(
        len(a.key)
        == (
            1
            if a.cmd in ("combine-contributions", "decapsulate-contribution")
            else f.recipient_count
        )
    )
    if _dialog.get() and a.cmd in ("unseal", "check"):
        # Only prompt when the trusted signature authenticates the extra factor.
        a.passphrase = bool(f.flags & FACTOR)
    keys = _keys(a)
    if a.cmd == "decapsulate-contribution":
        require(not streaming and len(keys) == len(a.to) == 1)
        dst.write(
            contribute(
                raw, keys[0], combiner=_recipients(a, None)[0], trusted_signers=trust, context=c
            )
        )
        return
    phrase = a.verified_factor if a.cmd == "migrate-file" else _factor(a)
    if a.cmd == "combine-contributions":
        require(not streaming and len(keys) == 1 and len(a.contribution) == f.recipient_count)
        dst.write(
            combine_contributions(
                raw,
                [read(v) for v in a.contribution],
                keys[0],
                trusted_signers=trust,
                context=c,
                passphrase=phrase,
            )
        )
        return

    def decode(out: BinaryIO) -> None:
        """Open only the selected profile. No legacy fallback."""
        if streaming:
            src.seek(0)
            stream.open_stream(src, out, keys, trusted_signers=trust, context=c, passphrase=phrase)
        else:
            out.write(core.decrypt(raw, keys, trusted_signers=trust, context=c, passphrase=phrase))

    if a.cmd == "rekey":
        with TemporaryFile() as tmp:
            decode(tmp)
            _seal(a, tmp, dst, phrase)
    else:
        decode(dst)


def _migrate(a: Arg) -> None:
    """Seal and compare before publishing. Temporary plaintext requires protected storage."""
    with (
        output(a.out) as dst,
        source(a.packet) as original,
        TemporaryFile() as stage,
        TemporaryFile() as packet,
        TemporaryFile() as result,
    ):
        if a.kind == "export":
            require(not (a.old_identity or a.old_password or a.source_context))
            src = original
        else:
            migration.convert(
                original,
                stage,
                a.kind,
                a.old_identity,
                _phrase(None, label="Source passphrase") if a.old_password else None,
                a.source_context.encode(),
            )
            stage.seek(0)
            src = stage
        digest = _digest(src, "sha256")
        if a.digest_file:
            require(
                compare_digest(
                    bytes.fromhex(read(a.digest_file, 256).decode("ascii").strip()), digest
                )
            )
        phrase = _factor(a, True)
        _seal(a, src, packet, phrase)
        packet.seek(0)
        a.trust = [_path(a.sign, ".xsign").with_suffix(".xverify")]
        a.passphrase = False
        a.factor_file = None
        a.verified_factor = phrase
        _packet(a, packet, result)
        result.seek(0)
        require(compare_digest(digest, _digest(result, "sha256")))
        packet.seek(0)
        copyfileobj(packet, dst, 65536)
    _say("Verified the new packet against the source.")


def _self_test() -> None:
    """Check native operations with throwaway keys. Does not attest hardware or storage."""
    check_cleanup()
    keys = [generate_keypair() for _ in range(3)]
    signer = generate_signing_key()
    trust = [signer.public_key()]
    for suite in Suite:
        packet = core.encrypt(b"demo", [k.public_key() for k in keys], signer=signer, suite=suite)
        require(core.verify(packet, trust).recipient_count == 3)
        require(core.decrypt(packet, keys[::-1], trusted_signers=trust) == b"demo")
        for sample, supplied in (
            (packet, keys[:2]),
            (packet, keys[1:]),
            (packet, keys[::2]),
            (packet[:-1] + bytes([packet[-1] ^ 1]), keys),
        ):
            try:
                core.decrypt(sample, supplied, trusted_signers=trust)
            except XsiarError:
                continue
            fail()
    _say(
        "Self-test passed. Temporary buffer cleared. Both ciphers required all three keys and rejected tampering."
    )


def _run(a: Arg) -> None:
    """Dispatch CLI operations through protected file I/O. No network trust lookup."""
    cmd = a.cmd
    if cmd == "gui":
        from .gui import main as desktop

        require(desktop() == 0)
    elif cmd == "system":
        _say(
            "XSIAR 0.8.1",
            platform.system(),
            platform.machine(),
            "Python",
            platform.python_version(),
        )
    elif cmd == "memory-check":
        check_cleanup()
        _say(
            "Automatic cleanup passed for a disposable buffer. Other copies are outside this check."
        )
    elif cmd == "demo":
        _self_test()
    elif cmd == "vault":
        _say(
            vault.run(
                a.database,
                str(a.action),
                a.file,
                a.index,
                [_verify_key(path) for path in a.trust or []],
                a.context.encode(),
            )
        )
    elif cmd in ("hash", "sign", "verify-signature"):
        with source(a.packet) as src:
            digest = _digest(src, a.algorithm if cmd == "hash" else "sha512")
        statement = b"XSIAR/v3/file-signature" + digest
        if cmd == "hash":
            _say(digest.hex())
        elif cmd == "sign":
            write(a.out, _signer(a).sign(statement))
        else:
            _verify_key(a.trust).verify(read(a.signature), statement)
            _say("Both file signatures verified.")
    elif cmd == "ssh-keygen":
        from .ssh import create

        private, public = create(_phrase(a.passphrase_file, True, "OpenSSH password"))
        _pair(a.name, private, "", public, ".pub")
    elif cmd == "ssh-add":
        from io import BytesIO

        from .ssh import add_local

        with source(a.packet) as src:
            require(src.seek(0, 2) <= 160000)
            src.seek(0)
            plain = BytesIO()
            _packet(a, src, plain)
            require(plain.tell() <= 65536)
            add_local(plain.getvalue(), _phrase(None, label="OpenSSH password"), a.seconds)
    elif cmd == "check":
        with source(a.packet) as src, TemporaryFile() as verified:
            _packet(a, src, verified)
            if a.original:
                verified.seek(0)
                with source(a.original) as original:
                    require(
                        compare_digest(
                            _digest(original, "sha256"),
                            _digest(verified, "sha256"),
                        )
                    )
        _say("Verified and matched the original." if a.original else "Verified with all keys.")
    elif cmd == "migrate-file":
        _notice(a)
        _migrate(a)
    elif cmd == "password":
        require(sys.stdout.isatty())
        require(
            (a.words is None and a.separator is None) or (a.words is not None and a.groups is None)
        )
        _say(
            generator.generate(
                48 if a.length is None else a.length,
                words=a.words,
                separator=a.separator or "hyphen",
                groups=a.groups or tuple(generator.GROUPS),
            )
        )
    elif cmd == "enroll-group":
        _group(a)
    elif cmd == "sign-keygen":
        signer = generate_signing_key()
        _pair(
            a.name,
            keystore.lock(signer, _phrase(a.passphrase_file, True, "Signing passphrase")),
            ".xsign",
            signer.export_public(),
            ".xverify",
        )
    elif cmd in ("keygen", "passkey-keygen", "rotate"):
        _new(a)
    elif cmd == "passkey-check":
        _private(a.name, a)
        _say("match")
    elif cmd == "revoke":
        signer = _signer(a)
        bundle = read_bundle(read(_path(a.name, ".xpk")), signer.public_key())
        old = read(a.previous_list, 1048576) if a.previous_list else None
        write(a.revocations, revoke(bundle, signer, a.reason, old))
    elif cmd in ("export-public", "passkey-export-public", "key-info"):
        if a.name.suffix == ".xpk":
            bundle = read_bundle(read(a.name))
        else:
            bundle = _parts(a.name)[0]
        if cmd == "key-info":
            _say("Fingerprint", bundle.fp.hex())
            _say(
                "Expires",
                datetime.fromtimestamp(bundle.until, UTC).isoformat() if bundle.until else "never",
            )
        else:
            require(cmd != "passkey-export-public" or bundle.kind == 2)
            if a.name.suffix == ".xpk":
                data = read(a.name)
            else:
                raw = read(_path(a.name, ".xsk"), private=True)
                data = raw[2 : 2 + int.from_bytes(raw[:2], "big")]
            read_bundle(data)
            sys.stdout.buffer.write(data)
    elif cmd == "legacy-read":
        require(len(a.key) == 2)
        raw = read(a.packet, LIMIT + 8000)
        if a.part:
            raw = legacy.join_parts(raw, read(a.part, LIMIT + 8000))
        oldkeys = [legacy.old_key(read(k, private=True), _phrase(a.passphrase_file)) for k in a.key]
        write(a.out, legacy.read_archive(raw, oldkeys))
    elif cmd in ("inspect", "verify"):
        with source(a.packet) as f:
            _packet(a, f, None)
    else:
        if cmd in ("seal", "migrate-file", "rekey"):
            _notice(a)
        with output(a.out) as out, source(a.packet) as f:
            if cmd == "seal":
                _seal(a, f, out, _factor(a, True))
            else:
                _packet(a, f, out)


def main(argv: list[str] | None = None) -> int:
    """Return one error for all operational failures. Usage errors exit 2."""
    values = list(sys.argv[1:] if argv is None else argv)
    if values:
        values[0] = {
            "armour": "seal",
            "unarmour": "unseal",
            "encrypt": "seal",
            "decrypt": "unseal",
            "ssh-import": "migrate-file",
            "ssh-export": "unseal",
            "migrate": "migrate-file",
            "fingerprint": "key-info",
        }.get(values[0], values[0])
    args = parser().parse_args(values)
    try:
        _run(args)
        return 0
    except (Exception, KeyboardInterrupt):
        if args.cmd == "passkey-check":
            print("mismatch")
        else:
            print(XsiarError(), file=sys.stderr)
        return 1
