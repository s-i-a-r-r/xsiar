# 08 · USB, NFC and device checks

[Watch 00:39](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-08-USB-NFC-and-device-checks.mp4) · [Subtitles](XSIAR-08-USB-NFC-and-device-checks.srt) · [Reference](../PASSKEYS.md) · [All guides](README.md)

This is a hardware setup guide. Physical USB and NFC compatibility requires testing on your own device. After checking both holders, create the example packet with `xsiar seal note.txt mixed.xs3 --to desk --to tap` using the owner from guide 10.

### 00:00 · Prepare the reader

Choose the extra for your hardware. NFC also needs PC/SC drivers and a compatible reader.

```sh
python -m pip install "xsiar[fido2]==0.8.1"
python -m pip install "xsiar[nfc]==0.8.1"
```

### 00:06 · Enroll one USB key

With owner in place, connect only the intended compatible USB key. Confirm the prompts privately.

```sh
xsiar passkey-keygen desk --method fido2 --device-bound-only --expires 90d
```

### 00:13 · Test the same key

Use the same provider and policy. Look for match before you rely on this credential.

```sh
xsiar passkey-check desk --method fido2 --device-bound-only
```

### 00:19 · Use an NFC reader

For NFC, use the reader during both commands. Device compatibility needs a local test.

```sh
xsiar passkey-keygen tap --method fido2 --nfc
xsiar passkey-check tap --method fido2 --nfc
```

### 00:25 · Export public data

Use a binary-safe shell such as Bash and a fresh filename. Keep the .xsk descriptor and the device.

```sh
xsiar passkey-export-public desk > desk-share.xpk
```

### 00:32 · Match each method

For a packet sealed to desk and tap, list methods in key order. Both authenticators must participate.

```sh
xsiar check mixed.xs3 --trust owner --key desk --key tap --key-method fido2-bound --key-method nfc
```

[All videos](README.md) · [Next guide](XSIAR-09-Hash-sign-and-verify-files.md)
