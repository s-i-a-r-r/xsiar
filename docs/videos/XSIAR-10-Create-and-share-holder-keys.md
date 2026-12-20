# 10 · Create and share holder keys

[Watch 00:42](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-10-Create-and-share-holder-keys.mp4) · [Subtitles](XSIAR-10-Create-and-share-holder-keys.srt) · [Reference](../KEY_MANAGEMENT.md) · [All guides](README.md)

Use a private directory and a separate secret for every key. In later examples, `a` and `b` refer to these individual keys. The optional `local` group is a separate set.

### 00:00 · Create a signer

Start in a private folder. Set a signing passphrase. Protect owner.xsign and authenticate owner.xverify separately.

```sh
xsiar sign-keygen owner
```

### 00:08 · Add two holders

Each command creates a signed public bundle and a private holder file. Choose distinct passphrases.

```sh
xsiar keygen a --expires 90d
xsiar keygen b --expires 180d
```

### 00:15 · Confirm identity

Compare each fingerprint through a trusted channel. Check the expiry before sending new files.

```sh
xsiar key-info a
xsiar key-info b
```

### 00:21 · Share a bundle

In Bash, write the public bundle to a fresh file. Give senders .xpk files. Keep .xsk files with their holders.

```sh
xsiar export-public a > shared-a.xpk
```

### 00:28 · Create a local group

Alternatively, choose a new directory and repeat --member for each holder. All three will be required.

```sh
xsiar enroll-group local --member software@90d --member software@180d --member software@365d
```

### 00:35 · Check the group

Use the numbered filenames for group keys. Test a disposable file first. There is no partial recovery.

```sh
xsiar key-info local/holder-01
```

[All videos](README.md) · [Next guide](XSIAR-11-Protect-and-restore-a-test-file.md)
