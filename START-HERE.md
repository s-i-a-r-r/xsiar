# Start with XSIAR

[Watch the installation guide](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-05-Install-and-run-your-first-test.mp4) · [23 subtitled videos and transcripts](docs/videos/README.md)

[Compare editions](README.md#choose-your-edition) · [Install the Python edition](#python-edition) · [Try Rust](#rust-edition) · [Identify your installation](#check-your-edition)

**Moving from 0.7.0?** Keep your [original installation](https://github.com/s-i-a-r-r/xsiar/blob/v0.7.0/START-HERE.md), keys and files. Follow the [migration guide](docs/MIGRATION.md) in a separate environment. Both 0.8.1 editions require every selected recipient.

## Python edition

**Available on [PyPI](https://pypi.org/project/xsiar/0.8.1/)** as a universal XSIAR wheel and source archive. Choose this for a straightforward install with the desktop, terminal or Python library. The package uses `cryptography==51.0.1`. Its dependencies must support your platform. [Installation checks](https://github.com/s-i-a-r-r/xsiar/actions/workflows/portable.yml?query=branch%3Amain) cover Python 3.11, 3.12 and 3.13 on Windows, macOS and Linux.

With Python 3.11 or later, create a fresh environment in a new folder. Run the commands for your system.

**Windows PowerShell**

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install "xsiar[gui]==0.8.1"
.\.venv\Scripts\xsiar.exe demo
.\.venv\Scripts\xsiar.exe gui
```

**macOS and Linux**

```sh
python3 -m venv .venv
.venv/bin/python -m pip install "xsiar[gui]==0.8.1"
.venv/bin/xsiar demo
.venv/bin/xsiar gui
```

For the terminal and library, replace `xsiar[gui]==0.8.1` with `xsiar==0.8.1` and omit the last line. For other optional features see the [package guide](portable/README.md). [Start using the app](#start-without-extra-equipment).

## Rust edition

**Available as [source](https://github.com/s-i-a-r-r/xsiar/archive/refs/heads/main.zip) and GitHub Actions builds for evaluation.** PyPI 0.8.1 contains the Python edition only. The [Rust core](rust/xsiar-core) clears selected secret buffers, including the Argon2 working memory. Its [Python bindings](rust/xsiar-py) release the interpreter lock during core operations. The Python interface can still retain copies of secrets.

| Platform | [Native wheel builds](https://github.com/s-i-a-r-r/xsiar/actions/workflows/wheels.yml?query=branch%3Amain) | [Desktop builds](https://github.com/s-i-a-r-r/xsiar/actions/workflows/desktop.yml?query=branch%3Amain) |
| --- | --- | --- |
| Windows x64 | `win_amd64` | Windows x64 |
| macOS Apple silicon | `macosx_arm64` | Apple silicon |
| macOS Intel | `macosx_x86_64` | Intel |
| Linux x64 | `manylinux` and `musllinux` | Linux x64 archive |

The [native release checklist](docs/STATUS.md#limits-and-outstanding-work) remains open. These downloads expire and require GitHub sign-in. Check [build provenance](docs/RELEASE.md#signed-build-provenance) before running anything. Windows Authenticode and Apple Developer ID signing are outstanding.

## Run the desktop build

For the Rust edition, open the [desktop workflow](https://github.com/s-i-a-r-r/xsiar/actions/workflows/desktop.yml). Choose a successful run for the commit you want, sign in to GitHub and select the artifact for your operating system. Artifacts expire. The outer ZIP contains a checksum and an application archive. Compare the archive with its SHA-256 file before extracting it. A matching checksum only confirms that the archive matches the accompanying file.

| Platform | Artifact | Check and open |
| --- | --- | --- |
| Windows x64 | XSIAR-Windows-x64 | Run `Get-FileHash .\XSIAR-Windows-x64.zip` in PowerShell, compare the hash and extract the entire ZIP. Open XSIAR.exe. |
| macOS Apple silicon | XSIAR-macOS-Apple-Silicon | Run `shasum -a 256 -c XSIAR-macOS-Apple-Silicon.zip.sha256`, extract and open XSIAR.app. |
| macOS Intel | XSIAR-macOS-Intel | Run `shasum -a 256 -c XSIAR-macOS-Intel.zip.sha256`, extract and open XSIAR.app. |
| Linux x64 | XSIAR-Linux-x64 | Run `sha256sum -c XSIAR-Linux-x64.tar.gz.sha256`, extract and run XSIAR/XSIAR in a desktop session. |

Keep the application folder intact. Do not bypass platform warnings. If your OS refuses unsigned software, use the source build in an isolated environment. Keep any old XSIAR installation separate.

## Build from source

For the Rust edition, use Python 3.11 to 3.13, Rustup and the platform's Rust build tools. Download the [main source ZIP](https://github.com/s-i-a-r-r/xsiar/archive/refs/heads/main.zip) and open a terminal in the extracted repository. Use an empty Python virtual environment.

```sh
python -m pip install ".[gui,fido2,ssh]"
xsiar demo
xsiar gui
```

For a wheel without a compiler, install a compatible wheel from the [wheel workflow](https://github.com/s-i-a-r-r/xsiar/actions/workflows/wheels.yml) and its separately pinned desktop dependencies. See [build instructions](CONTRIBUTING.md).

## Automatic secret cleanup

This feature runs automatically in 0.8.1. Upgrading from 0.8.0 requires no changes to your keys or packets. In the environment where you installed XSIAR, run the following commands. Omit `[gui]` for a terminal-only installation.

```sh
python -m pip install --upgrade "xsiar[gui]==0.8.1"
python -m xsiar --version
python -m xsiar memory-check
```

For the Rust desktop, use the [desktop workflow](https://github.com/s-i-a-r-r/xsiar/actions/workflows/desktop.yml?query=branch%3Amain) and follow the [desktop verification steps](#run-the-desktop-build). Select **Run self-test** and look for **Temporary buffer cleared**.

The desktop generator clears the displayed value after 60 seconds, when settings change, on navigation or when you close the window. **Clear result** removes it immediately. Store a new passphrase securely before using it. Clipboard copies are separate. [Read the cleanup limits](docs/THREAT_MODEL.md#automatic-secret-cleanup).

## Check your edition

Both editions report `0.8.1` and use the same package name. Install them in separate environments. For a Python installation, run these commands with that environment’s Python interpreter. On Windows use `.\.venv\Scripts\python.exe` in place of `python`. On macOS and Linux use `.venv/bin/python`.

```sh
python -m xsiar --version
python -c "import xsiar.api as api; print('Rust' if hasattr(api, '_native') else 'Python')"
python -m xsiar demo
```

The second command identifies the loaded 0.8.1 message backend. It cannot verify a download’s origin. The packaged desktop archives listed above use the Rust core.

## Start without extra equipment

Select **Run self-test** at the bottom of the sidebar. Temporary keys protect a sample message with each supported cipher. The test checks that every two-key subset and a damaged packet fail. It needs no user credentials or files. In a terminal, run `xsiar demo`. This test does not exercise your storage, passkey provider or operating system trust settings.

For a real workflow with disposable files, choose **Set up keys**. Leave each holder on **Local passphrase**. Start with three holders, or set **Keys required** to any number from 2 through 32. Keep separate passwords for the signer and each recipient. Losing any required key or unlocking credential permanently prevents access.

## Protect a test file

1. In **Set up keys**, choose an empty private directory. Pick a passphrase, browser passkey or compatible USB security key and an expiry for each holder. Choose **Create keys**. You will create a signing password and enter it again to authorize the public bundles.
2. In **Protect a file**, select a sample file. The desktop fills in the signer and selected public bundles from this session. If you restarted, select owner.xsign and all required .xpk files. **Select** replaces a selection. **Add** includes more files from another folder. Use the same file cipher you selected during setup.
3. Choose a fresh destination, confirm the warning and sign. The original stays readable. The .xs3 file is the encrypted copy.
4. In **Verify a file**, select the .xs3 file and your trusted owner.xverify. Choose the comparison option, original file and all .xsk files to check the bytes. A signature check alone verifies origin.
5. In **Open a file**, choose the .xs3, trusted signer and all .xsk files. Provide the original context. The desktop asks for any extra file passphrase after signature verification. Complete each prompt. Check the new file in its normal application.

![XSIAR setup with independent holder policies](docs/images/keys.png)

Keep owner.xsign private. Share owner.xverify through a trusted channel. Share .xpk bundles with the sender. Keep each .xsk with its intended holder and protect any extra copies. For mixed groups after restarting, select **Choose separately for each key** and match each file to its original unlock method. **File tools** can check an existing browser or USB passkey against its .xsk. See the [CLI method list](docs/KEY_MANAGEMENT.md) for automation. Losing a required key, credential or extra passphrase permanently prevents access.

[Passkeys](docs/PASSKEYS.md) · [Command examples](docs/COOKBOOK.md) · [Integrate XCQE](docs/XCQE.md)
