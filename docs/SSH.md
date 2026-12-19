# OpenSSH identities

OpenSSH login and XSIAR access use different credentials. A .xpk cannot be pasted into authorized_keys. Use the ssh extra for encrypted OpenSSH key generation.

```sh
xsiar ssh-keygen workstation
xsiar ssh-import workstation workstation.xs3 --to a --to b --key a --key b
xsiar ssh-export workstation.xs3 workstation-copy --key a --key b --trust owner
```

The first command makes a password-encrypted Ed25519 OpenSSH identity and a separate .pub file. Use a password of at least 15 characters and at most 72 UTF-8 bytes. Skip this step when you already have an export. The second command is verified v3 file migration. The third restores the exact original bytes to a fresh file. An export of an unencrypted input is itself unencrypted. Protect it accordingly.

On a trusted POSIX system with a running local OpenSSH agent, use `xsiar ssh-add workstation.xs3 --key a --key b --trust owner --seconds 300` to load a password-protected Ed25519 identity after opening the packet. Enter the OpenSSH password when prompted. The agent holds the usable key until it expires or you remove it. No remote host is contacted by XSIAR. Do not use an untrusted or forwarded agent.

Other export formats may be protected as opaque bytes. Live rotation and site enrollment remain with the original services.
