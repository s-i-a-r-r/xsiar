# XSIAR guides

[Watch the 23 subtitled how-to videos](videos/README.md) · [Read the installation steps](videos/XSIAR-05-Install-and-run-your-first-test.md)

[![Checks on main](https://github.com/s-i-a-r-r/xsiar/actions/workflows/reference.yml/badge.svg?branch=main&event=push)](https://github.com/s-i-a-r-r/xsiar/actions/workflows/reference.yml)
[![Apache License 2.0](https://img.shields.io/badge/License-Apache%202.0-00796b)](../LICENSE)

**[Python or Rust?](../README.md#choose-your-edition)** Install [Python 0.8.1 from PyPI](../START-HERE.md#python-edition) or evaluate the [Rust builds on GitHub](../START-HERE.md#rust-edition). Both editions require all recipient keys. If you use 0.7.0, keep its [original instructions](https://github.com/s-i-a-r-r/xsiar/tree/v0.7.0/docs) for migration.

| I want to | Start here |
| --- | --- |
| 🖥️ Install or open XSIAR | [Desktop and terminal setup](../START-HERE.md) · [Main source ZIP](https://github.com/s-i-a-r-r/xsiar/archive/refs/heads/main.zip) |
| 🔐 Protect a file and compare the copy | [File protection](ARMOUR.md) · [Command cookbook](COOKBOOK.md) |
| 🔑 Manage credentials | [Key files](KEY_MANAGEMENT.md) · [Passkeys](PASSKEYS.md) · [Rotation and expiry](KEY_LIFECYCLE.md) |
| 📦 Move existing data | [Migration guide](MIGRATION.md) · [OpenSSH identities](SSH.md) |
| 🧩 Protect application records | [XCQE](XCQE.md) · [API](API.md) · [Messages](MESSAGES.md) · [Event capture](CAPTURE.md) |
| 📐 Understand the format | [Design](DESIGN.md) · [Packet layout](FORMAT.md) · [Padding](PADDING.md) |
| 🛡️ Review risk | [No recovery](NO_RECOVERY.md) · [Threat model](THREAT_MODEL.md) · [Report a problem](../SECURITY.md) |
| 🧪 Check the evidence | [Feature checklist](STATUS.md) · [Validation](VALIDATION.md) · [Dependency reviews](../supply-chain/README.md) · [Independent audit scope](AUDIT_PACKAGE.md) · [Release checklist](RELEASE.md) |

**Keep the original.** Work with disposable data while security review is open. Losing any required key or extra passphrase permanently locks the protected copy.

[Back to XSIAR](../README.md) · [Changelog](../CHANGELOG.md) · [Get involved](../CONTRIBUTING.md)
