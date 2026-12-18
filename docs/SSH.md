# OpenSSH identity guide

XSIAR protects a standard software Ed25519 signing key locally. OpenSSH handles the network handshake, host verification and login. The identity is conventional Ed25519, with no post-quantum authentication claim. The independent ML-KEM keys used for file encryption cannot authenticate an SSH login.

## Setup

Use a disposable test account with an alternate working login. From the repository root install `python -m pip install ".[ssh]"` for encrypted OpenSSH import and export. A current OpenSSH client is required for the SSH commands.

```bash
xsiar ssh-keygen lab --protect both
ssh-keygen -lf lab.pub
```

This produces `lab.pub` and `lab.xssh`. Register **only the public file** with your own test server or authorized Git host. Verify its fingerprint. Choose `phrase` for a private terminal without a local browser. Choose `passkey` or `both` for a trusted browser supporting [device verification](PASSKEYS.md).

## Option A · Temporary agent identity

Use an existing, trusted POSIX OpenSSH agent with a local SSH_AUTH_SOCK. When no agent is available in a Linux shell you can create a temporary one in a subshell.

```bash
(
  eval "$(ssh-agent -s)"
  trap 'ssh-agent -k >/dev/null' EXIT
  xsiar ssh-add lab.xssh --seconds 300
  ssh-add -T lab.pub
  ssh -o IdentitiesOnly=yes -i lab.pub user@your-test-host
)
```

Use your actual test username and host. Confirm the host fingerprint independently. XSIAR passes the unlocked private key to ssh-add over stdin. No plaintext key file is written by XSIAR. A running agent can sign without another passkey prompt until the key expires. Other processes with socket access may also use the identity. Never use a forwarded agent socket for this operation. Agent life is 300 seconds by default and configurable from 1 to 3600. Expiry does not end active sessions. If needed remove this one identity with `ssh-add -d lab.pub`.

## Option B · Standard password-protected OpenSSH file

```bash
xsiar ssh-export lab.xssh lab.openssh
ssh -o IdentitiesOnly=yes -i lab.openssh user@your-test-host
```

An export is an independent, sensitive copy. The new passphrase alone unlocks it. Do not export if you need to enforce a passkey for every unlock. XSIAR requires a new strong export password of at least 15 characters and at most 72 UTF-8 bytes. On Windows secure the file with private ACLs. POSIX agent integration is unavailable on Windows.

## Import and relock

For a trusted, explicitly named software Ed25519 OpenSSH key, run `xsiar ssh-import ./existing-test-key imported --protect both`. The original stays in place. Do not feed unknown key files to a password parser. Compare the original public fingerprint with `ssh-keygen -lf imported.pub`. Hardware-backed security keys, RSA, ECDSA, SSH certificates, PuTTY and arbitrary PEM formats are outside this importer.

Change local protection with `xsiar relock lab.xssh replacement.xssh --protect both`. The public identity stays the same. Old and exported copies continue to work. To revoke a compromised identity remove its public key at the server and provision a new key pair.

## Python

```python
from xsiar import ssh, browser_passkey

key = ssh.generate_identity()
protected = ssh.protect_identity(key, passkey=browser_passkey)
restored = ssh.unlock_identity(protected, passkey=browser_passkey)
assert ssh.public_line(key) == ssh.public_line(restored)
```

This creates a real passkey. The protected format uses the key envelope in [FORMAT.md](FORMAT.md) with the distinct domain `XS-SSH01`, a 32-byte Ed25519 seed and a 16-byte tag. It has a separate KDF domain and PRF input from the ML-KEM format. Agent and export commands require the matching user factors.

[OpenSSH ssh](https://man.openbsd.org/ssh) · [ssh-add](https://man.openbsd.org/ssh-add) · [ssh-keygen](https://man.openbsd.org/ssh-keygen) · [Ed25519 in SSH](https://www.rfc-editor.org/rfc/rfc8709)
