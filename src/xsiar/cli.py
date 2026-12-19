"""CLI for explicit, single-file encryption and recovery."""

import argparse
import getpass
import os
import sys
import tempfile
import warnings
from contextlib import ExitStack, contextmanager
from contextvars import ContextVar
from functools import partial
from itertools import combinations
from pathlib import Path
from secrets import token_hex

from cryptography.exceptions import UnsupportedAlgorithm

from . import (
    XsiarError,
    __version__,
    box,
    browser_passkey,
    commands,
    decrypt,
    encrypt,
    fingerprint,
    generate_key,
    hybrid,
    load_public,
    lock,
    public_pem,
    recovery,
    ssh,
    unlock,
)
from ._files import stable_input
from .keys import MAX_KEY, policy, recovery_credential
from .xcqe import LIMIT, OVERHEAD, PART_HEADER

PART_LIMIT = PART_HEADER + (LIMIT + OVERHEAD + 1) // 2


def _read(name, limit):
    path = Path(name)
    if not path.is_file():
        raise XsiarError("Expected an existing regular file.")
    with stable_input(path) as f:
        data = f.read(limit + 1)
    if len(data) > limit:
        if limit in (LIMIT, box.MAX_PACKET, commands.migration.MAX_INPUT):
            raise XsiarError(
                "Single messages support up to 16 MiB of plaintext. Use File protection for larger files or a trusted export."
            )
        if limit == MAX_KEY:
            raise XsiarError(
                "This key file is too large. Check the key type and select the matching key file."
            )
        raise XsiarError(f"Selected input exceeds the {limit:,}-byte limit for this field.")
    return data


def _publish(files):
    files = list(files)
    with _staged([name for name, _ in files]) as handles:
        for handle, (_, data) in zip(handles, files, strict=True):
            handle.write(data)


@contextmanager
def _staged(paths):
    """Stage files, then atomically link each one without clobbering a destination."""
    staged = []
    published = []
    try:
        with ExitStack() as stack:
            handles = []
            for dest in paths:
                dest = Path(dest)
                if os.path.lexists(dest):
                    raise FileExistsError(f"Output exists. Choose a new name for {dest.name}.")
                f = stack.enter_context(
                    tempfile.NamedTemporaryFile(dir=dest.parent, prefix=".xsiar-", delete=False)
                )
                staged.append((Path(f.name), dest))
                handles.append(f)
            yield handles
            for f in handles:
                f.flush()
                os.fsync(f.fileno())
        for temp, dest in staged:
            os.link(temp, dest)
            published.append((temp, dest))
    except BaseException:
        for temp, dest in published:
            try:
                if not dest.is_symlink() and temp.samefile(dest):
                    dest.unlink()
            except OSError:
                print("Check for incomplete output.", file=sys.stderr)
        raise
    finally:
        for temp, _ in staged:
            temp.unlink(missing_ok=True)


_prompt = ContextVar("prompt", default=None)
_progress = ContextVar("progress", default=None)
MODES = {"phrase": 1, "passkey": 2, "both": 3}


def _notice(message):
    if callback := _progress.get():
        callback(message)
    else:
        print(message, file=sys.stderr)


def _ask(prompt):
    if callback := _prompt.get():
        return callback(prompt)
    # Refuse getpass's echoing stdin fallback on headless systems.
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            return getpass.getpass(prompt)
        except (getpass.GetPassWarning, EOFError) as exc:
            raise XsiarError(
                "A private interactive terminal is required. Use the Python API for automation."
            ) from exc


def _factors(mode, label, creating=False, *, enrollment=None):
    options = {}
    if mode & 1:
        phrase = _ask(f"Passphrase for {label!r}: ")
        if creating and phrase != _ask(f"Repeat passphrase for {label!r}: "):
            raise XsiarError("Passphrases differ.")
        options["passphrase"] = phrase
    if mode & 2:
        _notice(f"Continue in your browser for {label!r}.")
        options["passkey"] = (
            partial(browser_passkey, enrollment=enrollment) if enrollment else browser_passkey
        )
    return options


def _load(name):
    data = _read(name, MAX_KEY)
    try:
        mode = policy(data)
    except XsiarError as exc:
        raise XsiarError(
            "Choose a protected ML-KEM private .key file, not a public, SSH or signing key."
        ) from exc
    return unlock(data, **_factors(mode, name))


def _demo():
    keys = [generate_key() for _ in range(3)]
    msg = b"XSIAR local demo"
    parts = encrypt(msg, [k.public_key() for k in keys])
    for pair in combinations(parts, 2):
        for holders in combinations(keys, 2):
            if decrypt(pair, holders) != msg:
                raise XsiarError("Round trip failed.")
    altered = parts[0][:-1] + bytes([parts[0][-1] ^ 1])
    try:
        decrypt([altered, parts[1]], keys[:2])
    except XsiarError:
        print("Recovered 9/9 combinations. Modified part rejected. No files written.")
        return
    raise XsiarError("Tamper check failed.")


class _StrictParser(argparse.ArgumentParser):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, allow_abbrev=False, **kwargs)


def _parser():
    p = _StrictParser(
        prog="xsiar",
        description="Hybrid Armour, verified migration, SSH and file recovery.",
    )
    p.add_argument("--version", action="version", version="%(prog)s " + __version__)
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("demo", help="test all nine recovery routes in memory")
    for cmd, desc in [
        ("keygen", "create PREFIX.key and PREFIX.pub"),
        ("relock", "protect an existing key in a new file"),
    ]:
        g = sub.add_parser(cmd, help=desc)
        if cmd == "relock":
            g.add_argument("existing")
            g.add_argument("output")
        else:
            g.add_argument("prefix")
        g.add_argument(
            "--protect",
            choices=["phrase", "passkey", "both"],
            default="phrase" if cmd == "keygen" else None,
            required=cmd == "relock",
            help="passkey allows device PIN or biometrics. both requires a passphrase too",
        )
    sub.add_parser("fingerprint", help="print a public key fingerprint").add_argument("public")
    kit = sub.add_parser("recovery-keygen", help="create protected recovery pairs A, B and C")
    kit.add_argument("prefix")
    kit.add_argument(
        "--protect",
        choices=MODES,
        default="phrase",
        help="default for all three holders (default: phrase)",
    )
    for letter in "ABC":
        kit.add_argument(
            f"--protect-{letter.lower()}",
            choices=MODES,
            help=f"override protection for holder {letter}",
        )
    e = sub.add_parser("encrypt", help="write PREFIX.1.xsiar through PREFIX.3.xsiar")
    e.add_argument("input")
    e.add_argument("prefix")
    e.add_argument("public", nargs=3)
    d = sub.add_parser("decrypt", help="recover OUTPUT from two parts and two keys")
    d.add_argument("output")
    d.add_argument("parts", nargs=2)
    d.add_argument("private", nargs=2)
    v = sub.add_parser("verify", help="test authenticated recovery in memory")
    v.add_argument("--original", help="compare restored bytes against this file")
    v.add_argument("parts", nargs=2)
    v.add_argument("private", nargs=2)
    r = sub.add_parser("repair", help="recreate a missing encrypted part without keys")
    r.add_argument("output")
    r.add_argument("parts", nargs=2)
    for name in ("seal", "unseal"):
        new = sub.add_parser(
            name,
            help=("encrypt one file" if name == "seal" else "open a sealed file")
            + " or use - for pipes",
        )
        new.add_argument("input")
        new.add_argument("output")
        new.add_argument(
            "--context",
            default="",
            help="optional public UTF-8 context, required again at decryption",
        )
        if name == "seal":
            new.add_argument("--cipher", choices=tuple(box.CIPHERS), default="chacha20")
            new.add_argument(
                "--to",
                metavar="PUBLIC",
                help="use one XSIAR public key instead of a passphrase",
            )
        else:
            new.add_argument("--identity", metavar="KEY", help="the matching XSIAR private key")
    for name in ("ssh-keygen", "ssh-import"):
        cmd = sub.add_parser(name, help="create or import a protected OpenSSH Ed25519 identity")
        if name == "ssh-import":
            cmd.add_argument("source")
        cmd.add_argument("prefix")
        cmd.add_argument("--protect", choices=("phrase", "passkey", "both"), default="phrase")
    export = sub.add_parser(
        "ssh-export", help="create a separate password-encrypted OpenSSH copy for ssh -i"
    )
    export.add_argument("identity")
    export.add_argument("output")
    agent = sub.add_parser("ssh-add", help="unlock an identity in the local OpenSSH agent")
    agent.add_argument("identity")
    agent.add_argument(
        "--seconds", type=int, default=300, help="agent lifetime, 1 to 3600 seconds"
    )
    commands.register(sub)
    return p


def _single(a):
    creating = a.cmd == "seal"
    limit = LIMIT if creating else box.MAX_PACKET
    data = sys.stdin.buffer.read(limit + 1) if a.input == "-" else _read(a.input, limit)
    if len(data) > limit:
        raise XsiarError("Input exceeds the size limit.")
    context = a.context.encode()
    if creating:
        opts = (
            {"recipient": load_public(_read(a.to, MAX_KEY))}
            if a.to
            else _factors(1, "message", True)
        )
        out = box.seal(data, context=context, cipher=a.cipher, **opts)
    else:
        opts = {"private_key": _load(a.identity)} if a.identity else _factors(1, "message")
        out = box.open_sealed(data, context=context, **opts)
    if a.output == "-":
        if sys.stdout.isatty():
            raise XsiarError("Redirect binary output to a file or pipe.")
        sys.stdout.buffer.write(out)
    else:
        _publish([(a.output, out)])


def _ssh_load(path):
    blob = _read(path, MAX_KEY)
    return ssh.unlock_identity(blob, **_factors(ssh.identity_policy(blob), path))


def _ssh(a):
    if a.cmd == "ssh-export":
        if os.path.lexists(a.output):
            raise XsiarError("Output exists. Choose a new filename.")
        print(
            "The exported key can be used with its new password alone. Keep it private.",
            file=sys.stderr,
        )
        key = _ssh_load(a.identity)
        options = _factors(1, "new OpenSSH copy", True)
        _publish([(a.output, ssh.export_identity(key, **options))])
        print("Created an independently password-protected OpenSSH key.")
        return
    if a.cmd == "ssh-add":
        if not 1 <= a.seconds <= 3600:
            raise XsiarError("Choose a lifetime of 1 to 3600 seconds.")
        ssh.add_identity(_ssh_load(a.identity), seconds=a.seconds)
        print(f"Identity sent to agent with a {a.seconds}-second lifetime.")
        return
    private = a.prefix + ".xssh"
    public = a.prefix + ".pub"
    if os.path.lexists(private) or os.path.lexists(public):
        raise XsiarError("Output already exists. Choose a new prefix.")
    if a.cmd == "ssh-keygen":
        sk = ssh.generate_identity()
    else:
        source = _read(a.source, MAX_KEY)
        current = _ask("Original OpenSSH passphrase (empty if unencrypted): ")
        sk = ssh.import_identity(source, password=current.encode() or None)
    mode = MODES[a.protect]
    blob = ssh.protect_identity(sk, **_factors(mode, private, True))
    _publish([(private, blob), (public, ssh.public_line(sk))])
    print(f"Created {private!r} and {public!r}. Share only the .pub file.")


def _recovery_set(a):
    names = [f"{a.prefix}-{letter}" for letter in "ABC"]
    paths = [name + ext for name in names for ext in (".key", ".pub")]
    if any(os.path.lexists(p) for p in paths):
        raise XsiarError("A recovery key already exists. Choose a new set name.")
    modes = [MODES[getattr(a, "protect_" + c) or a.protect] for c in "abc"]
    credentials = set()
    if sum(bool(mode & 2) for mode in modes) == 1:
        _notice("The two passphrase-only holders can recover together without a passkey.")
    code = token_hex(4)
    # Check the destination before starting enrollment. Stage all six outputs
    # together so a rejected or interrupted holder does not publish a partial set.
    attempted = False
    try:
        with _staged(paths) as outputs:
            for i, mode in enumerate(modes):
                holder = "ABC"[i]
                enrollment = f"{holder}-{code}" if mode & 2 else None
                label = f"Holder {holder} ({i + 1} of 3)"
                if enrollment:
                    label += f" · set {code}"
                _notice(f"{label} · Preparing recovery key")
                k = generate_key()
                options = _factors(mode, label, True, enrollment=enrollment)
                attempted |= bool(enrollment)
                protected = lock(k, **options)
                del options
                if enrollment:
                    credential = recovery_credential(protected)
                    if credential in credentials:
                        raise XsiarError(
                            "The same passkey was returned twice. Use a different passkey for every holder."
                        )
                    credentials.add(credential)
                outputs[2 * i].write(protected)
                outputs[2 * i + 1].write(public_pem(k.public_key()))
                del k
    except KeyboardInterrupt:
        if attempted:
            _notice(
                f"Setup interrupted. Your provider may retain unused passkeys for set {code}."
            )
        raise
    except (XsiarError, OSError) as exc:
        warning = (
            f" Your provider may retain unused passkeys for set {code}." if attempted else ""
        )
        raise XsiarError(f"Recovery setup stopped. {exc}{warning}") from exc
    print(
        "Saved three .pub and three .key files. Keep each private key with its holder. Verify recovery before relying on the set."
    )


def _run(a):
    if a.cmd in commands.COMMANDS:
        return commands.run(a)
    if a.cmd == "relock":
        from . import signatures

        blob = _read(a.existing, MAX_KEY)
        if blob.startswith(signatures.DOMAIN):
            mode = MODES[a.protect]
            options = _factors(signatures.policy(blob), a.existing)
            signer = signatures._unlock(blob, **options)
            updated = signatures._protect(signer, **_factors(mode, a.output, True))
            _publish([(a.output, updated)])
            print("Signing key reprotected. Old copies remain valid.")
            return
    if a.cmd == "relock" and blob.startswith(hybrid.DOMAIN):
        seed = commands._load(a.existing)
        mode = MODES[a.protect]
        _publish([(a.output, hybrid.protect(seed, **_factors(mode, a.output, True)))])
        print("Hybrid key reprotected. Old copies remain valid.")
        return
    if a.cmd in ("seal", "unseal"):
        return _single(a)
    if a.cmd.startswith("ssh-"):
        return _ssh(a)
    if a.cmd == "relock" and blob.startswith(ssh.DOMAIN):
        sk = _ssh_load(a.existing)
        mode = MODES[a.protect]
        protected = ssh.protect_identity(sk, **_factors(mode, a.output, True))
        _publish([(a.output, protected)])
        print("Reprotected SSH identity. The original copy remains valid.")
        return
    if a.cmd == "demo":
        return _demo()
    if a.cmd == "fingerprint":
        print(fingerprint(load_public(_read(a.public, MAX_KEY))))
    elif a.cmd in ("keygen", "relock"):
        fresh = a.cmd == "keygen"
        sk = generate_key() if fresh else _load(a.existing)
        path = a.prefix + ".key" if fresh else a.output
        mode = MODES[a.protect]
        protected = lock(sk, **_factors(mode, path, True))
        outputs = [(path, protected)]
        if fresh:
            outputs.append((a.prefix + ".pub", public_pem(sk.public_key())))
        _publish(outputs)
        print("Public key SHA-256:", fingerprint(sk.public_key()))
        if not fresh:
            print("Verify the new file. The old key remains valid.")
    elif a.cmd == "recovery-keygen":
        _recovery_set(a)
    elif a.cmd == "encrypt":
        try:
            pk = [load_public(_read(path, MAX_KEY)) for path in a.public]
        except XsiarError as exc:
            raise XsiarError(
                "Select three XSIAR recovery .pub files. SSH, signing and file keys cannot split a backup."
            ) from exc
        size = recovery.split_file(a.input, a.prefix, pk)
        print(
            f"Split {size:,} bytes into .1.xsiar, .2.xsiar and .3.xsiar. Verify two before moving the originals."
        )
    else:
        if a.cmd == "repair":
            missing = recovery.recover(a.parts, output=a.output)
            print(f"Rebuilt part {missing}. Verify with two keys before trusting these parts.")
            return
        recovery.preflight(a.parts)
        if Path(a.private[0]).resolve() == Path(a.private[1]).resolve():
            raise XsiarError(recovery.WRONG)
        keys = [_load(path) for path in a.private]
        size = recovery.recover(
            a.parts, keys, getattr(a, "output", None), getattr(a, "original", None)
        )
        if a.cmd == "verify":
            print(f"Authenticated {size} bytes in memory. No plaintext written.")
        else:
            print(f"Authenticated and recovered {size} bytes.")


def main(argv=None):
    args = _parser().parse_args(argv)
    try:
        return _run(args) or 0
    except (XsiarError, OSError, UnsupportedAlgorithm) as exc:
        print("xsiar:", exc, file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
    return 0
