# 09 · Hash, sign and verify files

[Watch 00:40](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-09-Hash-sign-and-verify-files.mp4) · [Subtitles](XSIAR-09-Hash-sign-and-verify-files.srt) · [Reference](../COOKBOOK.md) · [All guides](README.md)

Use the signer from guide 10. The desktop and terminal commands are alternatives. Start with a fresh signature path for each test. Hash choices include `sha256`, `sha512`, `sha3_256` and `sha3_512`.

### 00:00 · Compare a digest

In File tools, choose SHA-256 digest and browse to note.txt. Run the tool and compare the entire trusted digest.

### 00:07 · Choose a hash

Use the algorithm named by the sender. A digest alone cannot identify who sent the file.

```sh
xsiar hash note.txt
xsiar hash note.txt --algorithm sha3_512
```

### 00:13 · Sign the original

Select Sign a file, the unchanged document, a fresh .sig path and your .xsign key. Click Run tool.

### 00:20 · Send two files

This terminal alternative creates a detached signature. The document stays readable. Share both files.

```sh
xsiar sign note.txt note.sig --sign owner
```

### 00:27 · Check the sender

Choose Verify a detached signature. Select the file, its .sig and an independently confirmed .xverify key.

### 00:34 · Read the result

Run the check. Look for Both file signatures verified. If it fails, stop and confirm the source.

```sh
xsiar verify-signature note.txt note.sig --trust owner
```

[All videos](README.md) · [Next guide](XSIAR-10-Create-and-share-holder-keys.md)
