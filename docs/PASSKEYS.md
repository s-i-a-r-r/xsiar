# Passkey identities

A passkey authorizes re-deriving one recipient key. Registration creates a public descriptor. Keep it available and keep a separately verified signed public bundle. Each device must provide a repeatable PRF result after presence and verification. XSIAR checks the derived public key every time. It cannot retrieve, export or reset the authenticator credential. Losing the descriptor or the only credential can permanently prevent decryption.

## Choose a provider

| Environment | How to test |
| --- | --- |
| Windows, Apple, Linux desktop | Choose browser. A local browser with WebAuthn PRF and a compatible passkey manager is required. Try enrollment and passkey-check with disposable data first. |
| Nearby phone | Use the browser's device picker if it forwards PRF. Never forward the localhost URL. |
| USB CTAP2 security key | Install the fido2 extra. Use the fido2 method and connect only the intended device. It must support verified hmac-secret. |
| NFC reader | Install the nfc extra, PC/SC drivers and a supported reader. Select fido2 with NFC. Physical compatibility remains unverified. |

XSIAR runs a short-lived loopback page on a random port using the localhost RP. A secret in the URL fragment authorizes requests. The local browser, authenticator and host are trusted. The app checks user presence and verification flags and uses the PRF result locally. It does not operate a website login service or enroll a Google or Apple account. Register separate credentials at those sites. A synced provider may restore a passkey through its own account controls. That trust is outside XSIAR. Device-bound-only rejects the backup-eligible flag. It does not attest to a particular model, physical location or person. Do not treat similar devices or a familiar location as authentication.

Let B be the [fixed domain prefix](FORMAT.md#authenticated-bytes). The PRF salt is SHA-256 of B followed by ASCII `passkey-salt` and a 16-byte random key ID. HKDF-SHA512 with this ID as salt and B followed by ASCII `keygen` as info expands 32 PRF bytes to 96 bytes. The first 64 bytes feed ML-KEM-1024 seed import, the rest X25519. Native cryptography 51.0.1 implements both. Never store or log PRF bytes. Python and JavaScript cannot guarantee complete erasure.

## Check a passkey in the desktop

Choose **File tools**, then **Check an existing passkey**. Select the original .xsk and choose the original client, browser or USB. Verify the request on your device. This checks whether that credential still derives the expected public key. It does not check the other holders or open a packet. Use **Verify a file** with the comparison option for a full read test.

## Physical acceptance procedure

On a trusted local workstation with an interactive terminal, install the main wheel and the pinned fido2 dependency. Connect a single disposable test key. Run `python tools/passkey_device.py` for USB, or `python tools/passkey_device.py --transport nfc` with PC/SC installed. The tool requests confirmation before creating a localhost credential. It requires user verification twice, refuses backup eligibility and opens a disposable packet with the freshly derived key and two temporary software keys. It also checks that the software keys alone are insufficient. A new credential can consume a slot on the device. No credential is deleted automatically.

Use an attended session. Never enter a PIN into an Actions log or share remote control of the device. A passing local result covers one authenticator and transport only. Simulated provider tests exercise the harness separately.

On each OS record the OS, browser, provider, firmware, transport and success or failure only. Never record the URL, identifiers, key material or PIN. Create a disposable device-bound identity, verify it after restarting, and open a disposable packet with every other required key. Check cancellation, wrong device and an unavailable PRF produce no output. Repeat on a separate synced test account and verify that device-bound-only refuses a backup-eligible credential. Never reset a working credential to test loss.

For a three-key setup see [Three keys in one session](KEY_MANAGEMENT.md#three-keys-in-one-session). Each registration uses a fresh key ID. Choose separate authenticators or accounts if you need independent custody. Device-bound policy is checked at enrollment and every derivation. A lost device-bound credential permanently prevents opening all packets that require it.
