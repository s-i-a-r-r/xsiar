"""Interactive acceptance check with a real USB or NFC authenticator. No remote PIN input."""

import argparse
import sys
from functools import partial
from secrets import compare_digest, token_bytes

from xsiar import XsiarError, decrypt, encrypt, generate_keypair, generate_signing_key
from xsiar.errors import require
from xsiar.fido import fido_passkey
from xsiar.passkeys import Provider, derive_key, enroll


def exercise(provider: Provider) -> None:
    """Check device-bound enrollment and fresh unlock. Does not attest device identity."""
    descriptor, initial = enroll(provider, device_bound_only=True)
    public = initial.public_key()
    del initial
    others = [generate_keypair(), generate_keypair()]
    signer = generate_signing_key()
    trust = [signer.public_key()]
    data = token_bytes(128)
    packet = encrypt(data, [public, *(k.public_key() for k in others)], signer=signer)
    try:
        decrypt(packet, others, trusted_signers=trust)
    except XsiarError:
        pass
    else:
        raise RuntimeError("Incomplete group accepted")
    key = derive_key(descriptor, provider, device_bound_only=True)
    result = decrypt(packet, [*others, key], trusted_signers=trust)
    require(compare_digest(result, data))


def main() -> int:
    """Require local operator confirmation. Never read credentials from arguments."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--transport", choices=("usb", "nfc"), default="usb")
    args = parser.parse_args()
    if not sys.stdin.isatty():
        print("Use an interactive terminal on the device host.")
        return 2
    print("Connect one disposable test authenticator. This creates a localhost credential.")
    print("Keep the device connected for two verified requests. No private key is saved.")
    try:
        if input("Type TEST to begin: ") != "TEST":
            return 2
        exercise(partial(fido_passkey, nfc=args.transport == "nfc"))
    except (Exception, KeyboardInterrupt):
        print("Device check incomplete. No result recorded.")
        return 1
    print("Device-bound enrollment, fresh unlock and three-key round trip passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
