<p align="center">
  <img src="src/xsiar/icon.png" width="108" alt="XSIAR icon">
</p>
<h1 align="center">XSIAR</h1>
<p align="center"><strong>Encrypt a file. Verify the copy. Keep the original format.</strong></p>
<p align="center">
  <a href="https://github.com/s-i-a-r-r/xsiar/actions/workflows/ci.yml"><img alt="Checks" src="https://github.com/s-i-a-r-r/xsiar/actions/workflows/ci.yml/badge.svg"></a>
  <a href="START-HERE.md"><img alt="Windows, macOS and Linux" src="https://img.shields.io/badge/desktop-Windows%20%C2%B7%20macOS%20%C2%B7%20Linux-162942"></a>
  <a href="https://pypi.org/project/xsiar/0.4.0rc2/"><img alt="PyPI release 0.4.0rc2" src="https://img.shields.io/badge/PyPI-0.4.0rc2-176c8e"></a>
  <a href="LICENSE"><img alt="Apache 2.0" src="https://img.shields.io/badge/license-Apache_2.0-075f5a"></a>
</p>
<p align="center">
  <a href="ABOUT.md">About XSIAR</a> ·
  <a href="https://github.com/s-i-a-r-r/xsiar/releases/download/v0.4.0rc2/XSIAR-0.4.0rc2.zip"><strong>Download desktop ZIP</strong></a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="docs/COOKBOOK.md">Cookbook</a> ·
  <a href="docs/API.md">Python API</a> ·
  <a href="SECURITY.md">Security</a>
</p>

XSIAR encrypts files locally on **Windows, macOS and Linux**. You can protect a document, an SSH key backup or a password-protected archive. The encrypted copy has its own lock. Remove that layer and you get the exact bytes you started with, including any encryption already inside.

![XSIAR desktop with the Add Armour controls and passphrase guidance](docs/images/desktop.png)

**Which version should I use?** The [desktop download](START-HERE.md) and [PyPI package](https://pypi.org/project/xsiar/0.4.0rc2/) are **0.4.0rc2**, a release candidate. The screenshot shows **0.4.0rc3.dev0** on `main`, with automatic filename suggestions and a verification shortcut. [See the changes](CHANGELOG.md).

## Quick start

**Desktop** · [Check the ZIP checksum](https://github.com/s-i-a-r-r/xsiar/releases/download/v0.4.0rc2/SHA256SUMS.txt), extract the whole ZIP and open the [launcher for your computer](START-HERE.md). The launchers are unsigned and need internet access on first use.

**Terminal** · In a Python 3.11–3.15 virtual environment, try recovery with disposable data. No key files or account required.

```sh
python -m pip install "xsiar==0.4.0rc2"
xsiar demo
```

For the desktop, SSH and capture extras, install `python -m pip install "xsiar[gui,ssh,capture]==0.4.0rc2"` and run `xsiar gui`.

<details>
<summary>Install from source on Linux, macOS or Windows</summary>

Clone the repository, enter its directory and install in a virtual environment. The demo checks recovery with disposable data and leaves your files alone.

```sh
git clone https://github.com/s-i-a-r-r/xsiar.git
cd xsiar
```

### Linux and macOS

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install ".[gui,ssh,capture]"
xsiar demo
xsiar gui
```

### Windows PowerShell

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install ".[gui,ssh,capture]"
.\.venv\Scripts\python.exe -m xsiar demo
.\.venv\Scripts\python.exe -m xsiar gui
```

</details>

## Protect your first file

Start with a disposable file such as `notes.txt` in a private folder. Choose a fresh output name. The name and approximate size remain visible.

| Step | Desktop | Terminal |
| --- | --- | --- |
| **1 · Protect** | Open **Armour → Add Armour**. Select the file, choose `copy.xsa` and leave Recipient key blank. | `xsiar armour notes.txt copy.xsa` |
| **2 · Compare** | Select **Verify without saving**. Choose `copy.xsa` and the original `notes.txt`. | `xsiar check copy.xsa --original notes.txt` |
| **3 · Restore** | Select **Remove Armour**. Save to a new file in a private folder. | `xsiar unarmour copy.xsa restored.txt` |

Use a unique, long passphrase of at least 15 characters. Enter it only at the private prompt. **Keep an independent backup** and test the restored file in its usual application. If your archive already required a password, you still need it.

## What else can I do?

| Goal | Guide |
| --- | --- |
| Send a file to a public key or verify who signed it | [Hybrid recipients and signatures](docs/COOKBOOK.md#armour-in-four-commands) |
| Protect an SSH identity or load it into a local agent | [SSH key handling](docs/SSH.md) |
| Recover a backup with any two of three holders | [Recovery checklist](docs/RECOVERY.md) |
| Use a compatible device passkey | [Passkeys and recovery planning](docs/PASSKEYS.md) |
| Move supported legacy formats to XSIAR | [Migration formats](docs/MIGRATION.md) |
| Encrypt messages or capture application logs | [Messages](docs/MESSAGES.md) · [Write-only capture](docs/CAPTURE.md) |

## Before you rely on it

Armour processes 1 MiB chunks and has a 1 TiB format limit. Split recovery and single messages have a 16 MiB plaintext limit. File output needs a filesystem that supports hard links. Independent cryptographic review is pending.

[Format and equations](docs/ARMOUR.md) · [Implementation review](docs/AUDIT.md) · [Test evidence](docs/VALIDATION.md) · [Report a security concern privately](SECURITY.md#reporting-a-problem)

---

**Follow development** · Select **Watch → Custom → Releases** for new builds. Star the repository to bookmark it. If a step was confusing, [tell us where you got stuck](https://github.com/s-i-a-r-r/xsiar/issues/new?template=usability.yml) using a disposable example, or [make a first contribution](CONTRIBUTING.md).
