"""USB and PC/SC client. Requires the fido2 extra. No biometric collection."""

import getpass
import warnings
from hashlib import sha256
from secrets import token_bytes

from fido2.client import DefaultClientDataCollector, Fido2Client, UserInteraction
from fido2.ctap import CtapDevice
from fido2.ctap2.pin import ClientPin
from fido2.hid import CtapHidDevice
from fido2.webauthn import PublicKeyCredentialCreationOptions as Create
from fido2.webauthn import PublicKeyCredentialRequestOptions as Request

from .errors import fail, require


class _Touch(UserInteraction):
    def request_pin(self, permissions: ClientPin.PERMISSION, rp_id: str | None) -> str | None:
        """Request the authenticator PIN with echo disabled. Never a key passphrase."""
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            from .cli import _dialog

            return (_dialog.get() or getpass.getpass)("Authenticator PIN: ")


def _invoke(client: Fido2Client, cid: bytes | None, salt: bytes) -> tuple[bytes, bytes, int]:
    """Invoke WebAuthn PRF over CTAP hmac-secret. No emulation if unsupported."""
    require("hmac-secret" in client.info.extensions and len(salt) == 32)
    if cid is None:
        options = Create.from_dict(
            {
                "rp": {"id": "localhost", "name": "XSIAR local"},
                "user": {"id": token_bytes(32), "name": "XSIAR " + token_bytes(4).hex()},
                "challenge": token_bytes(32),
                "pubKeyCredParams": [
                    {"type": "public-key", "alg": -7},
                    {"type": "public-key", "alg": -257},
                ],
                "authenticatorSelection": {"userVerification": "required"},
                "extensions": {"prf": {}},
                "timeout": 90000,
            }
        )
        cid = client.make_credential(options).raw_id
    request = Request.from_dict(
        {
            "rpId": "localhost",
            "challenge": token_bytes(32),
            "allowCredentials": [{"type": "public-key", "id": cid}],
            "extensions": {"prf": {"eval": {"first": salt}}},
            "userVerification": "required",
            "timeout": 90000,
        }
    )
    reply = client.get_assertion(request).get_response(0)
    auth = reply.response.authenticator_data
    require(
        reply.raw_id == cid
        and auth.rp_id_hash == sha256(b"localhost").digest()
        and auth.is_user_present()
        and auth.is_user_verified()
    )
    ext = reply.client_extension_results.prf
    require(ext is not None and ext.results is not None)
    return cid, bytes(ext.results.first), int(auth.flags)


def fido_passkey(cid: bytes | None, salt: bytes, *, nfc: bool = False) -> tuple[bytes, bytes, int]:
    """Connect to one explicitly selected transport. Does not fall back to software."""
    try:
        device: CtapDevice
        if nfc:
            from fido2.pcsc import CtapPcscDevice

            device = next(iter(CtapPcscDevice.list_devices()))
        else:
            device = next(iter(CtapHidDevice.list_devices()))
        try:
            return _invoke(
                Fido2Client(
                    device,
                    DefaultClientDataCollector("https://localhost"),
                    user_interaction=_Touch(),
                ),
                cid,
                salt,
            )
        finally:
            device.close()
    except Exception:
        fail()
