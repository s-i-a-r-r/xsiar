# 11 · Protect and restore a test file

[Watch 00:32](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-11-Protect-and-restore-a-test-file.mp4) · [Subtitles](XSIAR-11-Protect-and-restore-a-test-file.srt) · [Reference](../COOKBOOK.md) · [All guides](README.md)

For repeat practice, use a fresh folder or new output names. The aliases `encrypt` and `armour` invoke `seal`. The aliases `decrypt` and `unarmour` invoke `unseal`.

### 00:00 · Seal a copy

Create a sample note.txt and use the keys from guide 10. Read the warning before confirming YES.

```sh
xsiar seal note.txt note.xs3 --to a --to b
```

### 00:06 · Inspect the packet

Check the key count and cipher. These details are unverified until you check the signatures.

```sh
xsiar inspect note.xs3
```

### 00:12 · Verify the signer

Use an independently confirmed owner.xverify. Signature verification needs no private holder files.

```sh
xsiar verify note.xs3 --trust owner
```

### 00:19 · Compare the contents

Unlock both holders. Look for Verified and matched the original before relying on the packet.

```sh
xsiar check note.xs3 --trust owner --key a --key b --original note.txt
```

### 00:25 · Save a fresh copy

Choose a new output path. Open copy.txt in its usual app. Keep the original until the comparison succeeds.

```sh
xsiar unseal note.xs3 copy.txt --trust owner --key a --key b
```

[All videos](README.md) · [Next guide](XSIAR-12-Add-context-and-a-file-password.md)
