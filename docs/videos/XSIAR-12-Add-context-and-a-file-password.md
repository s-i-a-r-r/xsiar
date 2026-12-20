# 12 · Add context and a file password

[Watch 00:49](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-12-Add-context-and-a-file-password.mp4) · [Subtitles](XSIAR-12-Add-context-and-a-file-password.srt) · [Reference](../COOKBOOK.md) · [All guides](README.md)

Start with `owner` from guide 10 and a disposable `report.pdf`. Use either the GUI or terminal to write the packet once. In the desktop, check and open prompt automatically when a verified packet requires an extra factor.

### 00:00 · Choose a cipher

The default is ChaCha20-Poly1305. For AES-256-GCM, select it during key setup and again when protecting the file.

### 00:08 · Create AES bundles

For this terminal example, use a signer named owner and create two new AES holder bundles.

```sh
xsiar keygen east --suite aes256
xsiar keygen west --suite aes256
```

### 00:14 · Bind the file

Enter a nonsecret label in Context. Keep the exact spelling, spaces and case for every check and read.

### 00:21 · Add a separate factor

Select Require an additional file passphrase. Store it safely. You still need both keys.

### 00:27 · Seal from the terminal

Use this command as an alternative to the desktop. Enter the extra secret only at the private prompt.

```sh
xsiar seal report.pdf report.xs3 --to east --to west --suite aes256 --context invoice-42 --passphrase
```

### 00:34 · Inspect before opening

Inspect metadata only shows untrusted details. Verify the signatures with the original context first.

### 00:41 · Check all factors

Repeat the context for both commands. Add --passphrase on check and unseal to request the extra factor.

```sh
xsiar verify report.xs3 --trust owner --context invoice-42
xsiar check report.xs3 --trust owner --key east --key west --context invoice-42 --passphrase
```

[All videos](README.md) · [Next guide](XSIAR-13-Rotate-keys-and-retire-old-ones.md)
