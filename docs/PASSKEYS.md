# Passkey setup and recovery

XSIAR needs a verified, repeatable secret to unlock a private key. A device saying “user present” would not protect a copied key file. XSIAR uses the [WebAuthn PRF extension](https://developer.mozilla.org/en-US/docs/Web/API/Web_Authentication_API/WebAuthn_extensions) to obtain 32 bytes per credential and salt.

## Pick your environment

| Environment | Recommended approach |
| --- | --- |
| Local Linux desktop | Use a PRF-capable browser and authenticator. A laptop fingerprint reader alone is insufficient. |
| Apple or Windows desktop | Try the browser flow with a compatible passkey provider. The platform decides which verification methods it offers. |
| Phone passkey | Only works if the desktop browser supports cross-device authentication and forwards PRF results. A localhost URL opened directly on a phone points at the phone. |
| SSH, containers, CI or servers | Use a long phrase through a protected terminal or the API and a secret manager. Avoid forwarding the loopback port. |

**Face ID is a possible device prompt, not a guaranteed mode.** XSIAR cannot select or prove which biometric was used, block an authenticator's PIN fallback, or access the enrolled template. A numeric PIN entered directly into XSIAR is unsupported. The device handles PIN attempts.

## Enrollment

1. Run `xsiar keygen holder --protect both` on your trusted desktop. Choose a long unique passphrase.
2. Continue only in the newly opened XSIAR tab. Check that the host is `localhost` and you initiated this action. Do not share the address or a screen recording.
3. Select **Create and verify**. Save the passkey, then approve the verification request. The authenticator may prompt twice.
4. Return to the terminal and check the final result. Confirm you have both the key file and the passkey. The passkey alone cannot restore a lost file.
5. Test recovery using that holder before relying on any copy. If setup stopped after registration, your provider may retain an unused credential. Check it carefully before removing anything.

## Recovery planning

Use three independent holders. Do not enroll every credential on the same phone or under the same synced account. Check what happens if a device is lost. Preserve the remaining keys and at least two matching parts.

To change a working key’s protection, run `xsiar relock holder.key replacement.key --protect both`. It opens the existing key and writes the same private key under fresh protection. This does not revoke old copies. For a lost or compromised key, recover with the other pair, create a new holder key and re-encrypt into a new packet. Old packets remain accessible to anyone who can still open an old pair.

## Local trust boundary

The bridge listens on IPv4 loopback for one short session. A random token travels in the URL fragment. The page removes it from the address bar and sends it in a custom header. The helper validates the host, origin, token, credential ID and response lengths. The browser requests user verification and checks the presence and verification flags. The local page sends the PRF output to the Python process over loopback HTTP. No third-party page assets load.

This is a trusted local key derivation flow. The Python process does not independently verify a remote WebAuthn signature or device attestation. Other services on localhost share the relying-party ID across ports. A malicious browser extension, local server, proxy, exposed session token or compromised OS can subvert the flow. Never run this bridge as an internet service. Only approve prompts immediately after your own command. Synced providers may replicate a passkey across devices.
