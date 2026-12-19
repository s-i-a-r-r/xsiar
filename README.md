<p align="center">
  <img src="src/xsiar/icon.png" width="108" alt="XSIAR icon">
</p>
<h1 align="center">XSIAR</h1>
<p align="center"><strong>Encrypt a file. Verify the copy. Keep the original format.</strong></p>
<p align="center">
  <a href="https://github.com/s-i-a-r-r/xsiar/actions/workflows/ci.yml"><img alt="Checks" src="https://github.com/s-i-a-r-r/xsiar/actions/workflows/ci.yml/badge.svg"></a>
  <a href="START-HERE.md"><img alt="Windows, macOS and Linux" src="https://img.shields.io/badge/desktop-Windows%20%C2%B7%20macOS%20%C2%B7%20Linux-162942"></a>
  <a href="https://pypi.org/project/xsiar/0.7.0/"><img alt="PyPI release 0.7.0" src="https://img.shields.io/badge/PyPI-0.7.0-176c8e"></a>
  <a href="LICENSE"><img alt="Apache 2.0" src="https://img.shields.io/badge/license-Apache_2.0-075f5a"></a>
</p>
<p align="center">
  <a href="ABOUT.md">About XSIAR</a> ·
  <a href="https://github.com/s-i-a-r-r/xsiar/releases/download/v0.7.0/XSIAR-0.7.0.zip"><strong>Download desktop ZIP</strong></a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="docs/COOKBOOK.md">Cookbook</a> ·
  <a href="docs/API.md">Python API</a> ·
  <a href="SECURITY.md">Security</a>
</p>

XSIAR encrypts files locally on **Windows, macOS and Linux**. You can protect a document, an SSH key backup or a password-protected archive. The encrypted copy has its own lock. Remove that layer and you get the exact bytes you started with, including any encryption already inside.

![XSIAR desktop showing the three-key setup and recovery guide](docs/images/desktop.png)

**New in XSIAR 0.7.0** · [Create a recovery set](docs/PASSKEYS.md#three-holders-in-one-setup) with separate passkeys, passphrases or both for A, B and C. Check each pair against the original before moving the keys. For a single encrypted copy with one password or one recipient, choose **Files → Armour**.

**Build with XCQE** · [Core encryption file](src/xsiar/xcqe.py) · [Integration guide](docs/XCQE.md) · [SQLite](examples/xcqe_sqlite.py) · [Node.js](examples/xcqe_node.mjs)

XSIAR combines three ideas in one [file format](docs/FORMAT.md). The cubic phase calculation and three-carrier model produce an authenticated table. The recovered symbols enter the file key derivation. Pairwise ML-KEM-1024 secrets let two holders unlock that key. ChaCha20-Poly1305 encrypts the data. The first two calculations run as a classical simulation. The post-quantum component is ML-KEM. The custom combination has no independent security proof.

## Quick start

**Desktop** · [Check the ZIP checksum](https://github.com/s-i-a-r-r/xsiar/releases/download/v0.7.0/SHA256SUMS.txt), extract the whole ZIP and open the [launcher for your computer](START-HERE.md). The launchers are unsigned and need internet access on first use.

**Terminal** · In a Python 3.11–3.15 virtual environment, try recovery with disposable data. No key files or account required.

```sh
python -m pip install "xsiar==0.7.0"
xsiar demo
```

For the desktop, SSH and capture extras, install `python -m pip install "xsiar[gui,ssh,capture]==0.7.0"` and run `xsiar gui`.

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

1. Choose **Files** for a document or **Migration** for an existing key export. Keep the first XCQE option. Drop your file onto Input file or click Browse, then review the suggested output name.
2. Click **Create recovery set**. Choose a private folder and a name such as `team`. For each holder select **Passphrase**, **Device passkey** or **Passphrase + device passkey**. To use one policy for everyone, set A and click **Apply A to all**. Click **Create three pairs**. Complete each prompt in order. For passkeys, match the holder and set code in the local browser. Click **Use these three keys** to fill A, B and C automatically.
3. Click **Encrypt and split** and then **Verify two parts**. Check the paths and click **Verify two parts** again. Unlock each selected private key with its own factors. For a new set, switch between A+B, B+C and A+C to check every holder. Look for confirmation that the contents match the original.
4. Try **Recovery → Recover a file** to a fresh filename. Any two different numbered parts and any two distinct private keys from the same set work. For example, parts 1 and 3 work with keys A and B.
5. Keep each private `.key` with its own holder and store the parts separately. The quick setup initially creates all six key files together. For independent custody, each holder can use **Keys → Single recovery pair** on their own device and share only their verified public `.pub`.

For an SSH private key, choose the private file itself as the input, for example `id_ed25519`. For a public backup, choose its `.pub` separately. Keep the original password and reader. See [migration examples](docs/MIGRATION.md) for other key types and live accounts.

## Make one Armour copy

Start with a disposable file such as `notes.txt` in a private folder. Choose a fresh output name. The name and approximate size remain visible.

| Step | Desktop | Terminal |
| --- | --- | --- |
| **1 · Protect** | Open **Files → Armour → One encrypted file**. Select the file, choose `copy.xsa` and leave Public key blank. | `xsiar armour notes.txt copy.xsa` |
| **2 · Compare** | Select **Set up verification**, review the paths and click **Verify file**. | `xsiar check copy.xsa --original notes.txt` |
| **3 · Restore** | Select **Armour → Restore an .xsa file**. Save to a new file in a private folder. | `xsiar unarmour copy.xsa restored.txt` |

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

XSIAR streams split files above 16 MiB in 4 MiB blocks. Armour streams 1 MiB chunks. Both file formats encode lengths up to 2⁶⁴ − 1 bytes. Free space, OS and filesystem limits apply. Messages, XSB conversion and the in-memory split API retain a 16 MiB plaintext limit. File output needs a filesystem that supports hard links. Independent cryptographic review is pending.

[XSIAR equations](docs/FORMAT.md) · [Armour](docs/ARMOUR.md) · [Implementation review](docs/AUDIT.md) · [Test evidence](docs/VALIDATION.md) · [Report a security concern privately](SECURITY.md#reporting-a-problem)

---

**Get updates** · Select **Watch → Custom → Releases** for new builds. If a step was confusing, [tell us where you got stuck](https://github.com/s-i-a-r-r/xsiar/issues/new?template=usability.yml) using a disposable example, or [make a first contribution](CONTRIBUTING.md).
