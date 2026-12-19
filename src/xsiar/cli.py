"""Local v3 operations. No server, backup service or command-line passwords."""

import argparse
import getpass
import os
import sys
import warnings
from datetime import UTC, datetime
from functools import partial
from pathlib import Path
from tempfile import TemporaryFile
from time import time
from typing import BinaryIO, Never

from . import api as core
from . import generator, keystore, legacy, passkeys, stream
from .aead import LIMIT, padded_size
from .contributions import combine_contributions, contribute
from .errors import XsiarError, fail, require
from .files import output, read, source, write
from .format import FACTOR, MAX_OVERHEAD, STREAM, HeaderInfo
from .keys import HybridPrivateKey, HybridPublicKey, generate_keypair
from .lifecycle import DURATIONS, Bundle, expiry, issue, read_bundle, revocations, revoke
from .sign import HybridSigningKey, HybridVerifyKey, generate_signing_key
from .suites import Suite

NOTICE = "No recovery. Every recipient key and any extra passphrase are required. Losing one permanently loses the data."
Arg = argparse.Namespace
METHODS = ("browser", "browser-bound", "fido2", "fido2-bound", "nfc", "nfc-bound", "software")


class Parser(argparse.ArgumentParser):
    def error(self, message: str) -> Never:
        """Hide supplied values in usage errors. Cannot hide the process command line."""
        self.exit(2, "Invalid arguments. See xsiar --help.\n")


def parser() -> Parser:
    """Expose only declared operations. No plaintext secrets on the command line."""
    root = Parser(prog="xsiar", description=NOTICE, allow_abbrev=False)
    root.add_argument("--version", action="version", version="XSIAR 3.0.0.dev0")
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
    password(add("sign-keygen", "name"))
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
        "rekey",
        "decapsulate-contribution",
        "combine-contributions",
    ):
        p = add(cmd, "packet", *(() if cmd == "verify" else ("out",)))
        p.add_argument("--context", default="")
        if cmd != "seal":
            p.add_argument("--trust", type=Path, required=True, action="append")
        if cmd == "verify":
            continue
        password(p)
        if cmd != "decapsulate-contribution":
            p.add_argument("--passphrase", action="store_true")
            p.add_argument("--factor-file", type=Path)
        if cmd in ("unseal", "rekey", "decapsulate-contribution", "combine-contributions"):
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
        if cmd in ("seal", "rekey", "decapsulate-contribution"):
            p.add_argument("--to", type=Path, action="append", required=True)
            p.add_argument("--owner", type=Path, action="append")
            p.add_argument("--revocations", type=Path)
        if cmd in ("seal", "rekey"):
            signer(p)
            suite(p)
            for opt in ("no-padding", "allow-expired", "i-understand-no-recovery", "stream"):
                p.add_argument("--" + opt, action="store_true")
    g = add("legacy-read", "packet", "out")
    password(g)
    g.add_argument("--part", type=Path)
    g.add_argument("--key", type=Path, action="append", required=True)
    return root


def _phrase(path: Path | None, creating: bool = False) -> str:
    """Prompt without echo or read a bounded file. Cannot erase immutable strings."""
    if path:
        s = read(path, 16384, True).decode().removesuffix("\n").removesuffix("\r")
    else:
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            s = getpass.getpass("Passphrase: ")
            if creating:
                require(s == getpass.getpass("Repeat passphrase: "))
    require(0 < len(s) <= 4096)
    return s


def _path(base: Path, ext: str) -> Path:
    """Resolve a conventional base name. Does not validate contents."""
    return base if base.suffix == ext else Path(str(base) + ext)


def _signer(a: Arg) -> HybridSigningKey:
    """Load a private signing pair. Does not authorize the owner externally."""
    k = keystore.unlock(
        read(_path(a.sign, ".xsign"), private=True),
        _phrase(a.sign_passphrase_file or a.passphrase_file),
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
            print(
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
        print("Created signed public .xpk and private-use .xsk files.")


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
            print(f"Create recipient {index} of {len(planned)}", file=sys.stderr)
            _new(member, owner)
    except BaseException:
        print(
            "Enrollment incomplete. Do not use this directory. Previously created credentials may remain on your authenticator.",
            file=sys.stderr,
        )
        raise
    print(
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
        print("Expired key material is being used for an existing packet.", file=sys.stderr)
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
        return _phrase(a.passphrase_file, creating)
    return None


def _notice(a: Arg) -> None:
    """Require explicit batch acknowledgement. Cannot ensure backups exist."""
    print(NOTICE, file=sys.stderr)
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
    print("Verified signatures" if verified else "Unverified metadata")
    print(
        f"All {f.recipient_count} recipient keys required. Suite {int(f.suite)}. Extra passphrase {'required' if f.flags & FACTOR else 'absent'}."
    )
    print("Signer", f.signer_fp.hex())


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
    keys = _keys(a)
    if a.cmd == "decapsulate-contribution":
        require(not streaming and len(keys) == len(a.to) == 1)
        dst.write(
            contribute(
                raw, keys[0], combiner=_recipients(a, None)[0], trusted_signers=trust, context=c
            )
        )
        return
    phrase = _factor(a)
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


def _run(a: Arg) -> None:
    """Dispatch CLI operations through protected file I/O. No network trust lookup."""
    cmd = a.cmd
    if cmd == "password":
        require(sys.stdout.isatty())
        require(
            (a.words is None and a.separator is None) or (a.words is not None and a.groups is None)
        )
        print(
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
            keystore.lock(signer, _phrase(a.passphrase_file, True)),
            ".xsign",
            signer.export_public(),
            ".xverify",
        )
    elif cmd in ("keygen", "passkey-keygen", "rotate"):
        _new(a)
    elif cmd == "passkey-check":
        _private(a.name, a)
        print("match")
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
            print("Fingerprint", bundle.fp.hex())
            print(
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
        if cmd in ("seal", "rekey"):
            _notice(a)
        with output(a.out) as out, source(a.packet) as f:
            if cmd == "seal":
                _seal(a, f, out, _factor(a, True))
            else:
                _packet(a, f, out)


def main(argv: list[str] | None = None) -> int:
    """Return one error for all operational failures. Usage errors exit 2."""
    args = parser().parse_args(argv)
    try:
        _run(args)
        return 0
    except (Exception, KeyboardInterrupt):
        if args.cmd == "passkey-check":
            print("mismatch")
        else:
            print(XsiarError(), file=sys.stderr)
        return 1
