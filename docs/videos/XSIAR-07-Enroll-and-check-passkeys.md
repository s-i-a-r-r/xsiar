# 07 · Enroll and check passkeys

[Watch 00:46](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-07-Enroll-and-check-passkeys.mp4) · [Subtitles](XSIAR-07-Enroll-and-check-passkeys.srt) · [Reference](../PASSKEYS.md) · [All guides](README.md)

Use the [device guide](../PASSKEYS.md) to check PRF support. Never share the localhost link, PIN or approval prompts. For USB, follow guide 08 before starting setup. Use a separate device or account for each independent holder.

### 00:00 · Browser enrollment

In Set up keys, choose Browser passkey. Use a provider that supports WebAuthn PRF.

### 00:06 · Choose custody

Device-bound passkey rejects credentials eligible for backup. Losing the only device can lock your files.

### 00:13 · Add a USB holder

For USB, install the fido2 extra first. Choose each method and expiry, then select Create keys.

### 00:19 · Confirm each request

For three browser passkeys in the terminal, create owner first in guide 10. Approve each local prompt privately.

```sh
xsiar enroll-group team
```

### 00:26 · Check a credential

Open File tools and select Check an existing passkey. Pick the matching .xsk descriptor.

### 00:32 · Choose the provider

Select the original browser or USB method. Click Run tool and approve on the device. Test each holder.

### 00:39 · Open a mixed group

In Open a file, select all .xsk files. Choose separately for each key and match each row to its device.

[All videos](README.md) · [Next guide](XSIAR-08-USB-NFC-and-device-checks.md)
