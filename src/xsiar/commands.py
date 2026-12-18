"""Armour, verified migration, public challenges and utility commands."""

import hashlib
import os
import platform
import sqlite3
from pathlib import Path

from . import armour, box, challenge, generator, hybrid, migration, signatures, vault
from ._files import stable_input
from .errors import XsiarError
from .keys import MAX_KEY

HASHES = ("sha256", "sha384", "sha512", "sha3_256", "sha3_512", "blake2b", "blake2s")


def digest(path, name="sha256"):
    if name not in HASHES or not Path(path).is_file():
        raise XsiarError("Choose a regular file and supported digest.")
    with stable_input(path) as f:
        return hashlib.file_digest(f, name).hexdigest()


def password(**options):
    return generator.generate(**options)


def _recipient(path):
    from .cli import _read

    if Path(path).suffix.lower() == ".xspub":
        raise XsiarError(
            "A .xspub verifies signatures. Choose an encryption .xhpub from Keys, or leave the recipient blank for a passphrase."
        )
    try:
        data = _read(path, hybrid.PUBLIC_SIZE)
        hybrid.parse(data)
    except XsiarError as exc:
        raise XsiarError(
            "Recipient key must be a valid X-Wing .xhpub. Create a file key pair in Keys and select its public file."
        ) from exc
    return data


def _rsa_key(path):
    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives import serialization as ser
    from cryptography.hazmat.primitives.asymmetric import rsa

    from .cli import _ask, _read

    if not path:
        raise XsiarError(
            "Select the original RSA private key (PEM or OpenSSH). A public key cannot decrypt."
        )
    raw = _read(path, MAX_KEY)
    if b"PRIVATE KEY-----" not in raw:
        raise XsiarError("Use the RSA private key, not the public key or a certificate.")
    password = (
        _ask("RSA key passphrase (leave empty for an unencrypted key): ").encode() or None
    )
    loader = (
        ser.load_ssh_private_key
        if raw.startswith(b"-----BEGIN OPENSSH PRIVATE KEY")
        else ser.load_pem_private_key
    )
    try:
        key = loader(raw, password)
        if isinstance(key, rsa.RSAPrivateKey):
            return key
    except (TypeError, ValueError, UnsupportedAlgorithm) as exc:
        raise XsiarError("Check the RSA private key format and its passphrase.") from exc
    raise XsiarError("This conversion requires an RSA private key.")


def system():
    return f"{platform.system()} {platform.release()} | {platform.machine()} | {os.cpu_count()} logical CPUs | Python {platform.python_version()}"


def register(sub):
    key = sub.add_parser("sign-keygen", help="create a protected ML-DSA-87 signing key")
    key.add_argument("prefix")
    key.add_argument("--protect", choices=["phrase", "passkey", "both"], default="phrase")
    for name, desc in [
        ("sign", "sign a file using .xskey"),
        ("verify-signature", "verify against a trusted .xspub"),
    ]:
        cmd = sub.add_parser(name, help=desc)
        cmd.add_argument("input")
        cmd.add_argument("identity")
        cmd.add_argument("signature")
    sub.add_parser("gui", help="launch the optional desktop interface")
    sub.add_parser("system", help="show local platform information")
    gen = sub.add_parser("password", help="generate a local passphrase or password")
    count = gen.add_mutually_exclusive_group()
    count.add_argument("--length", type=int, default=48, help="15 to 1024 characters")
    count.add_argument("--words", type=int, help="8 to 64 independent random words")
    gen.add_argument("--separator", choices=generator.SEPARATORS, default="hyphen")
    gen.add_argument(
        "--groups", choices=generator.GROUPS, nargs="+", default=list(generator.GROUPS)
    )
    h = sub.add_parser("hash", help="compute a file digest")
    h.add_argument("input")
    h.add_argument("--algorithm", choices=HASHES, default="sha256")
    g = sub.add_parser("hybrid-keygen", help="generate X-Wing .xhpub and protected .xhkey")
    g.add_argument("prefix")
    g.add_argument("--protect", choices=["phrase", "passkey", "both"], default="phrase")
    for name, helptext in [
        ("armour", "wrap any regular file"),
        ("unarmour", "restore exact inner bytes"),
        ("check", "authenticate all Armour chunks without output"),
    ]:
        p = sub.add_parser(name, help=helptext)
        p.add_argument("input")
        if name != "check":
            p.add_argument("output")
        else:
            p.add_argument("--original", help="compare against this file in memory")
        if name == "armour":
            p.add_argument("--digest-file", help="trusted plaintext SHA-256 file")
            p.add_argument("--to", help="X-Wing .xhpub file, otherwise prompt for phrase")
            p.add_argument("--cipher", choices=tuple(box.CIPHERS), default="chacha20")
        else:
            p.add_argument("--identity", help="protected .xhkey file")
        p.add_argument("--context", default="")
    f = sub.add_parser(
        "migrate-file", help="protect and verify any exported key, token or binary file"
    )
    f.add_argument("input")
    f.add_argument("output")
    f.add_argument("--identity", help="destination X-Wing .xhkey for round-trip verification")
    f.add_argument("--digest-file", help="optional trusted SHA-256 of the export")
    f.add_argument("--context", default="")
    f.add_argument("--cipher", choices=tuple(box.CIPHERS), default="chacha20")
    m = sub.add_parser("migrate", help="convert a known source into a verified .xsb file")
    m.add_argument("input")
    m.add_argument("output")
    m.add_argument("--from", dest="source", required=True, choices=migration.SOURCES)
    m.add_argument(
        "--old-identity", help="XSIAR .key for XSB or private PEM/OpenSSH key for RSA"
    )
    m.add_argument("--new-identity", help="XSIAR .key for verified destination")
    m.add_argument("--digest-file", help="trusted 64 hex digit plaintext SHA-256 file")
    m.add_argument("--source-context", default="")
    m.add_argument("--context", help="default inherits source context")
    m.add_argument("--cipher", choices=tuple(box.CIPHERS), default="chacha20")
    c = sub.add_parser(
        "challenge", help="build public test files with a dedicated private identity"
    )
    c.add_argument("identity")
    c.add_argument("prefix")
    c = sub.add_parser("judge", help="check a proposed 64-hex answer offline")
    c.add_argument("prefix")
    v = sub.add_parser("vault", help="maintain a local archive of small XSIAR containers")
    ops = v.add_subparsers(dest="action", required=True)
    for op in ("init", "add", "list", "get", "backup"):
        p = ops.add_parser(op)
        p.add_argument("database")
        if op == "get":
            p.add_argument("index", type=int)
        if op in ("add", "get", "backup"):
            p.add_argument("file")


COMMANDS = {
    "sign-keygen",
    "sign",
    "verify-signature",
    "gui",
    "system",
    "password",
    "hash",
    "hybrid-keygen",
    "armour",
    "unarmour",
    "check",
    "migrate",
    "migrate-file",
    "challenge",
    "judge",
    "vault",
}


def _load(path):
    from .cli import _factors, _read

    blob = _read(path, MAX_KEY)
    try:
        mode = hybrid.policy(blob)
    except XsiarError as exc:
        raise XsiarError(
            "Select the matching private .xhkey created with your .xhpub recipient key."
        ) from exc
    return hybrid.unlock(blob, **_factors(mode, path))


def _migrate(a):
    from .cli import _ask, _factors, _load, _publish, _read

    if a.old_identity and a.source not in ("xsb", "rsa-oaep-sha256"):
        raise XsiarError("Select an old private key only for RSA or XSB.")
    if os.path.lexists(a.output):
        raise XsiarError("Output exists.")
    expected = None
    if a.digest_file:
        expected = bytes.fromhex(_read(a.digest_file, 68).decode("ascii").strip())
        if len(expected) != 32:
            raise XsiarError(
                "Choose a text file with exactly 64 hexadecimal SHA-256 characters."
            )
    elif a.source == "verified-export":
        raise XsiarError("A trusted --digest-file is required for exported plaintext.")
    data = _read(a.input, migration.MAX_INPUT)
    old = None
    if a.source in migration.AEAD:
        old = bytes.fromhex(_ask("Original raw key (hex): "))
    elif a.source == "fernet":
        old = _ask("Fernet key (URL-safe base64): ").encode()
    elif a.source == "rsa-oaep-sha256":
        old = _rsa_key(a.old_identity)
    elif a.source == "xsb":
        old = _load(a.old_identity) if a.old_identity else _ask("Old XSIAR passphrase: ")
    new = (
        {"identity": _load(a.new_identity)}
        if a.new_identity
        else _factors(1, "new packet", True)
    )
    packet = migration.migrate(
        data,
        source=a.source,
        old_secret=old,
        source_context=a.source_context.encode(),
        context=None if a.context is None else a.context.encode(),
        cipher=a.cipher,
        expected_sha256=expected,
        **new,
    )
    _publish([(a.output, packet)])
    print("Verified new packet in memory. Original retained.")


def run(a):
    from .cli import _ask, _factors, _publish, _read

    if a.cmd in ("armour", "migrate-file", "unarmour", "check"):
        armour._preflight(
            a.input,
            getattr(a, "output", None),
            writing=a.cmd in ("armour", "migrate-file"),
            identity=bool(getattr(a, "identity", None)),
        )
    if a.cmd == "gui":
        from .gui import main

        return main()
    if a.cmd == "system":
        print(system())
    elif a.cmd == "sign-keygen":
        mode = {"phrase": 1, "passkey": 2, "both": 3}[a.protect]
        blob, pub = signatures.create(**_factors(mode, a.prefix, True))
        _publish([(a.prefix + ".xskey", blob), (a.prefix + ".xspub", pub)])
        print("Signer SHA-256", hashlib.sha256(pub).hexdigest())
    elif a.cmd == "sign":
        blob = _read(a.identity, MAX_KEY)
        sig = signatures.sign(a.input, blob, **_factors(signatures.policy(blob), a.identity))
        _publish([(a.signature, sig)])
        print(
            "Signed the file statement. Share the signature and verify the signer fingerprint independently."
        )
    elif a.cmd == "verify-signature":
        signatures.verify(a.input, _read(a.signature, 4627), _read(a.identity, 2592))
        print("Valid signature for the supplied public key.")
    elif a.cmd == "hash":
        print(digest(a.input, a.algorithm))
    elif a.cmd == "password":
        import sys

        if not sys.stdout.isatty():
            raise XsiarError("Use a private terminal.")
        print(password(length=a.length, words=a.words, separator=a.separator, groups=a.groups))
    elif a.cmd == "hybrid-keygen":
        seed = hybrid.generate_seed()
        pub = hybrid.public(seed)
        mode = {"phrase": 1, "passkey": 2, "both": 3}[a.protect]
        blob = hybrid.protect(seed, **_factors(mode, a.prefix, True))
        _publish([(a.prefix + ".xhkey", blob), (a.prefix + ".xhpub", pub)])
        print(
            f"Created {a.prefix}.xhpub for encryption and {a.prefix}.xhkey for recovery. Keep the private file secret. SHA-256 {hybrid.fingerprint(pub)}"
        )
    elif a.cmd in ("armour", "migrate-file"):
        expected = None
        if a.digest_file:
            try:
                expected = bytes.fromhex(_read(a.digest_file, 68).decode("ascii").strip())
                if len(expected) != 32:
                    raise ValueError
            except ValueError as exc:
                raise XsiarError(
                    "Choose a trusted text file with 64 SHA-256 hex digits."
                ) from exc
        if a.cmd == "migrate-file":
            factors = (
                {"seed": _load(a.identity)}
                if a.identity
                else _factors(1, "new key backup", True)
            )
            n = armour.migrate_file(
                a.input,
                a.output,
                context=a.context.encode(),
                cipher=a.cipher,
                expected_sha256=expected,
                **factors,
            )
            print(
                f"Verified {n:,} bytes against the original export. Restore through Files with the same protection."
            )
            return
        opts = {"recipient": _recipient(a.to)} if a.to else _factors(1, "Armour", True)
        n = armour.protect(
            a.input,
            a.output,
            context=a.context.encode(),
            cipher=a.cipher,
            expected_sha256=expected,
            **opts,
        )
        print(f"Protected {n} bytes. Keep the original and run xsiar check.")
    elif a.cmd in ("unarmour", "check"):
        opts = {"seed": _load(a.identity)} if a.identity else _factors(1, "Armour")
        if a.cmd == "check":
            n = armour.check(a.input, original=a.original, context=a.context.encode(), **opts)
            print(f"Verified {n} bytes in memory.")
        else:
            n = armour.restore(a.input, a.output, context=a.context.encode(), **opts)
            print(f"Restored {n} bytes.")
    elif a.cmd == "migrate":
        try:
            _migrate(a)
        except XsiarError:
            raise
        except ValueError as exc:
            raise XsiarError("Invalid key or digest encoding.") from exc
    elif a.cmd == "challenge":
        packet, pub, manifest = challenge.create(_load(a.identity))
        _publish(
            [
                (a.prefix + ".xsa", packet),
                (a.prefix + ".xhpub", pub),
                (a.prefix + ".json", manifest),
            ]
        )
        print(
            "Prepared three public files. Keep the private identity separate. No prize was announced."
        )
    elif a.cmd == "judge":
        challenge.verify(
            _read(a.prefix + ".xsa", 2048),
            _read(a.prefix + ".json", 4096),
            _ask("Proposed answer (64 hex digits): "),
        )
        print("Commitment matches. Confirm the original manifest and submission rules.")
    elif a.cmd == "vault":
        try:
            path = a.database
            if a.action == "init":
                vault.init(path)
            elif a.action == "add":
                print("Stored entry", vault.add(path, _read(a.file, box.MAX_PACKET)))
            elif a.action == "get":
                if not 0 < a.index < 2**63:
                    raise XsiarError("Invalid entry number.")
                _publish([(a.file, vault.get(path, a.index))])
            elif a.action == "backup":
                vault.backup(path, a.file)
            else:
                for i, n in vault.entries(path):
                    print(i, n, "bytes")
        except sqlite3.Error as exc:
            raise XsiarError("Cannot access this archive.") from exc
