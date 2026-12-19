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

## Three holders in one setup

Open **Files → Create recovery set** or **Keys → Three recovery pairs**. Choose a base name in a private folder. Set each holder separately or select **Device passkey** for A and click **Apply A to all**. This copies the protection choice only. The default remains a passphrase for each key.

![Desktop recovery set with a passkey for A, both factors for B and a passphrase for C](images/recovery-set.png)

1. Click **Create three pairs**. XSIAR prompts for A, then B, then C. Each holder sets a separate passphrase if selected. With **Passphrase + device passkey**, the holder needs both factors at every unlock.
2. For each passkey, check that the newly opened tab uses `localhost`. Match the holder letter and eight-character set code against XSIAR. Choose **Create and verify** and approve the device requests. Do not share the verification URL. The code helps identify this set and is not a secret or proof of origin.
3. After the final confirmation in XSIAR, click **Use these three keys**. This fills the public key fields. Protect a disposable file, then click **Verify two parts**. Check A+B, then **Use keys B + C** and **Use keys A + C**, verifying each selection.
4. Preserve all three private key files separately with their holders. The passkey alone cannot recreate a missing file. The one-computer setup initially writes all six files to the same directory. For independent generation on separate computers, use the single-holder flow below and exchange only verified public keys.

### Terminal examples

Run one example at a time. Each uses a fresh base name.

```sh
xsiar recovery-keygen team --protect passkey
xsiar recovery-keygen office --protect both
xsiar recovery-keygen archive --protect-a passkey --protect-b both --protect-c phrase
xsiar recovery-keygen group --protect passkey --protect-c phrase
```

The default `--protect` policy applies to all holders unless a holder flag overrides it. A passkey prompt cannot run unattended. No supported device means that enrollment stops. XSIAR never silently changes the policy.

| Protection choices | Effect on any two-holder recovery |
| --- | --- |
| A passkey, B and C passphrase | B and C together need no device. |
| A passkey, B both, C passphrase | Every pair needs at least one passkey. |
| A, B and C passkey | Every pair needs two distinct passkeys. |
| A, B and C both | Every pair needs two passkeys and the two matching passphrases. |

XSIAR rejects a repeated credential ID in a new set. It cannot tell whether distinct credentials live on the same device or synced account. Use separate devices or accounts for independent recovery.

### If setup stops

XSIAR stages the six files and publishes them only after all holders complete setup. Cancellation or a provider error clears the staged files under normal conditions. An operating-system crash may leave temporary files. A browser may retain a passkey even when setup fails. Use the holder and set code to identify an unused entry. Confirm it is unrelated to any working backup before removing it. If a destination already exists, use a fresh name.

### Already have keys?

New keys cannot unlock existing backups. To keep your current public keys, use **Keys → Change key protection** separately for each private key. Save each to a new path and verify the replacement pair before relying on it. Older copies retain their original policy.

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
