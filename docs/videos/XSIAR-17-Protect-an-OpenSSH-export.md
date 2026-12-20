# 17 · Protect an OpenSSH export

[Watch 00:36](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-17-Protect-an-OpenSSH-export.mp4) · [Subtitles](XSIAR-17-Protect-an-OpenSSH-export.srt) · [Reference](../SSH.md) · [All guides](README.md)

`ssh-import` and `ssh-export` use the same file handling as `migrate-file` and `unseal`. The optional agent step requires an encrypted Ed25519 key, its original password and an existing trusted local POSIX agent.

### 00:00 · Install SSH support

Use a private workspace and a local export you control. Follow guide 10 first for owner, a and b.

```sh
python -m pip install "xsiar[ssh]==0.8.1"
```

### 00:07 · Create a test identity

Skip this step for an existing export. Choose a password of at least 15 characters and at most 72 UTF-8 bytes.

```sh
xsiar ssh-keygen workstation
```

### 00:14 · Archive the private file

The import verifies a byte-for-byte copy. It leaves the original SSH password and account settings unchanged.

```sh
xsiar ssh-import workstation workstation.xs3 --to a --to b --key a --key b
```

### 00:21 · Restore to a new path

Keep the restored file private. Compare it with the original before using it. Archive the .pub file separately.

```sh
xsiar ssh-export workstation.xs3 workstation-copy --key a --key b --trust owner
```

### 00:28 · Use a local agent

Optional on POSIX with a trusted local agent. Unlock both holders and enter the SSH password for five minutes of access.

```sh
xsiar ssh-add workstation.xs3 --key a --key b --trust owner --seconds 300
```

[All videos](README.md) · [Next guide](XSIAR-18-Stream-files-and-automate-jobs.md)
