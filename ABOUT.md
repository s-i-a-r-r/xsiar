<p align="center"><img src="src/xsiar/icon.png" width="84" alt="XSIAR"></p>
<h1 align="center">About XSIAR</h1>
<p align="center"><strong>File encryption you can check before you need the backup.</strong></p>
<p align="center">
  <a href="README.md#quick-start">Try XSIAR</a> ·
  <a href="START-HERE.md">Desktop guide</a> ·
  <a href="docs/COOKBOOK.md">Command examples</a> ·
  <a href="https://github.com/s-i-a-r-r/xsiar/releases/tag/v0.7.0">Release 0.7.0</a>
</p>

**Build with XCQE** · [Core encryption file](src/xsiar/xcqe.py) · [Integration guide](docs/XCQE.md) · [SQLite](examples/xcqe_sqlite.py) · [Node.js](examples/xcqe_node.mjs)

XSIAR combines three ideas in one [file format](docs/FORMAT.md). The cubic phase calculation and three-carrier model produce an authenticated table. The recovered symbols enter the file key derivation. Pairwise ML-KEM-1024 secrets let two holders unlock that key. ChaCha20-Poly1305 encrypts the data. The first two calculations run as a classical simulation. The post-quantum component is ML-KEM. The custom combination has no independent security proof.

## The one-file option

Imagine you have a password-protected archive from an older application. You want a second lock before you copy it to shared storage. You also need to know that your original application can still open it.

XSIAR calls that extra layer **Armour**. It treats the archive as a sequence of bytes, so you can add the layer without opening the archive, exporting its contents or sharing its password.

![Armour wraps the original bytes, then authenticates each chunk and compares the result with the original](docs/images/layers.svg)

## What each check tells you

| Question | How to answer it |
| --- | --- |
| Can I unlock the whole copy? | `xsiar check copy.xsa` authenticates every chunk in memory. |
| Did I protect the right file? | Add `--original archive.zip` to compare the recovered bytes with your local original by length and SHA-256. |
| Who sent it? | Verify a [detached signature](docs/COOKBOOK.md#verify-the-sender) with a public key whose fingerprint you confirmed independently. |
| Can I still use the contents? | Restore to a new location and open the result in the original application. Keep its password too. |

## Pick the right protection

**For your own files**, choose Files → Armour and leave the Public key field empty. A passphrase protects the copy. Use a password manager to keep a long, unique phrase. Losing it can mean losing the file.

**For a recipient**, use their verified `.xhpub` file. X-Wing combines ML-KEM-768 and X25519. Only the holder of the matching private key should be able to unlock the copy. That key can itself require a passphrase, a compatible passkey or both.

**For shared recovery**, use the separate [two-of-three format](docs/FORMAT.md). It needs two file parts and two distinct private keys. Test recovery before distributing anything. The parts alone are insufficient.

## What stays outside the lock

A filename, approximate size and filesystem metadata can still reveal information. Use a neutral name when sharing. Protect the originals, backups and unlocked device too. A file check cannot detect a rollback to an older authentic copy without an independent record.

The desktop, command line and Python library use the same file formats. The project uses established cryptographic primitives in custom formats. The [review record](docs/AUDIT.md) explains the remaining assurance gaps. In particular, wrapping a backup of an SSH private key does not change how SSH authenticates a live connection.

## Get involved

Follow [releases](https://github.com/s-i-a-r-r/xsiar/releases) for downloads, read the [change history](CHANGELOG.md) or [help refine a workflow](CONTRIBUTING.md). Report sensitive problems through the [security policy](SECURITY.md). Never attach private keys, real documents or passkey links to an issue.

<p align="center">Maintained by <a href="https://github.com/s-i-a-r-r">s-i-a-r-r</a> · <a href="LICENSE">Apache 2.0</a></p>
