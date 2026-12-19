<p align="center"><img src="src/xsiar/icon.png" width="86" alt="XSIAR"></p>

# XSIAR: Hybrid Post-Quantum File Encryption (All Keys Required)

XSIAR encrypts files and database records locally for groups of 2 to 32 recipients. Every recipient key is required to open a copy. Use the desktop application, command line or the XCQE module for Python and other applications.

[![Checks](https://github.com/s-i-a-r-r/xsiar/actions/workflows/reference.yml/badge.svg?branch=main)](https://github.com/s-i-a-r-r/xsiar/actions/workflows/reference.yml)
[![Desktop](https://github.com/s-i-a-r-r/xsiar/actions/workflows/desktop.yml/badge.svg?branch=main)](https://github.com/s-i-a-r-r/xsiar/actions/workflows/desktop.yml)
[![Published package](https://img.shields.io/pypi/v/xsiar?label=PyPI%20release)](https://pypi.org/project/xsiar/)
[![Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-00796b)](LICENSE)

**[Start here](START-HERE.md)** · [About](ABOUT.md) · [Commands](docs/COOKBOOK.md) · [Python API](docs/API.md) · [XCQE integration](docs/XCQE.md) · [Security](SECURITY.md)

**Not audited.** Main contains the v3 evaluation build. Use disposable data. The [published 0.7.0 release](https://github.com/s-i-a-r-r/xsiar/releases/tag/v0.7.0) uses different commands and file formats. Keep its [original guide](https://github.com/s-i-a-r-r/xsiar/blob/v0.7.0/README.md) and application until you have tested your [migration](docs/MIGRATION.md).

![XSIAR desktop with file selection, recipients, cipher and protection options](docs/images/desktop.png)

## Before protecting a file

**There is no recovery.** Losing one required key, its unlocking credential or an additional file passphrase permanently prevents decryption. Keep individual keys under separate control. Every extra copy needs protection. Check [key management](docs/KEY_MANAGEMENT.md) and the [access rule](docs/NO_RECOVERY.md).

A signer certifies the public bundles and signs the file. The private signing key cannot replace any recipient. Exchange the signer’s verification key through an independent, trusted channel. Share each recipient’s .xpk file with the sender. Keep .xsk files with their holders.

## Quick start

Install the [v3 desktop or source package](START-HERE.md). In **Set up keys**, choose an empty directory and the method and expiry for each holder. The desktop fills in the new set automatically. Choose **Protect a file**, then **Verify a file** to compare the encrypted copy with the original.

For the terminal, put a disposable note.txt in a private folder. This example uses two software keys. Choose different passwords when prompted.

```sh
xsiar sign-keygen owner
xsiar keygen alice --expires 90d
xsiar keygen bob --expires 90d
xsiar seal note.txt note.xs3 --to alice --to bob
xsiar unseal note.xs3 copy.txt --key bob --key alice --trust owner
```

Compare copy.txt with note.txt. For three browser passkeys use [group enrollment](docs/PASSKEYS.md). The [cookbook](docs/COOKBOOK.md) covers migration, file comparison, signatures, local archives and password generation.

## What is protected

| Property | How it works |
| --- | --- |
| Recipient access | Each holder contributes an ML-KEM-1024 and X25519 exchange. The key schedule requires all contributions. |
| File contents | ChaCha20-Poly1305 by default, or AES-256-GCM with matching bundles. Large files stream in 64 KiB chunks. |
| File origin | The CLI checks both ML-DSA-65 and Ed25519 signatures against the trusted signer. |
| Database fields | An application supplies the tenant, table, row, field and version. Moving a protected value changes its context. |
| Metadata | Padding reduces size precision. Recipient count, fingerprints and the size bucket remain visible. |

## Integrate with an application

Import [xsiar.xcqe](src/xsiar/xcqe.py) from the installed package. Try the [SQLite example](examples/xcqe_sqlite.py), [write-only log example](examples/capture.py) or [Node.js bridge](examples/xcqe_node.mjs). The module delegates encryption to the same native core used by the desktop.

[Format](docs/FORMAT.md) · [Design](docs/DESIGN.md) · [Threat model](docs/THREAT_MODEL.md) · [Validation](docs/VALIDATION.md) · [Release checklist](docs/RELEASE.md)

Author s-i-a-r-r · [Apache License 2.0](LICENSE)
