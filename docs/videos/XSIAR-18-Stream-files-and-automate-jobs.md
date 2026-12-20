# 18 · Stream files and automate jobs

[Watch 00:37](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-18-Stream-files-and-automate-jobs.mp4) · [Subtitles](XSIAR-18-Stream-files-and-automate-jobs.srt) · [Reference](../COOKBOOK.md) · [All guides](README.md)

Prepare the example inputs and keys first. The files `private/signer` and `private/extra` are placeholders for separately provisioned secrets with restricted permissions. Never commit those files.

### 00:00 · Plan free space

Large files stream automatically. Force streaming here with a sample file. Reserve protected temporary space.

```sh
xsiar seal large.bin large.xs3 --to a --to b --stream
```

### 00:07 · Check a stream

Compare the entire stream before relying on it. A full disk or failed check means you should keep the original.

```sh
xsiar check large.xs3 --trust owner --key a --key b --original large.bin
```

### 00:14 · Choose size privacy

Optional. Omitting padding can expose the exact length. Keep the default when file size is sensitive.

```sh
xsiar seal sample.bin exact.xs3 --to a --to b --no-padding
```

### 00:21 · Prepare automation

For unattended sealing, use separate, owner-only secret files. Accept the no-recovery rule only after testing all keys.

```sh
xsiar seal note.txt batch.xs3 --to a --to b --sign-passphrase-file private/signer --factor-file private/extra --i-understand-no-recovery
```

### 00:29 · Handle failures

Check exit status before publishing output. Zero means success, one means operation failure and two means invalid syntax.

```sh
xsiar verify batch.xs3 --trust owner
```

[All videos](README.md) · [Next guide](XSIAR-19-Encrypt-messages-in-Python.md)
