# Start with XSIAR

**Choose the guide that matches the installed version.** Run `xsiar --version` in a terminal.

| Your version | Where to start |
| --- | --- |
| 0.7.0 from PyPI or a previous desktop ZIP | [Original release](https://github.com/s-i-a-r-r/xsiar/releases/tag/v0.7.0) and [matching manual](https://github.com/s-i-a-r-r/xsiar/blob/v0.7.0/START-HERE.md) |
| XSIAR from [main](https://github.com/s-i-a-r-r/xsiar/archive/refs/heads/main.zip) | Follow this page with disposable data. The build is unsigned and unaudited. |
| Earlier archive or key export | Keep the original software and read [migration](docs/MIGRATION.md) first. |

## Run the desktop build

Open the [desktop workflow](https://github.com/s-i-a-r-r/xsiar/actions/workflows/desktop.yml). Choose a successful run for the commit you want, sign in to GitHub and select the artifact for your operating system. Artifacts expire. The outer ZIP contains a checksum and an application archive. Compare the archive with its SHA-256 file before extracting it. A matching checksum only confirms that the archive matches the accompanying file.

| Platform | Artifact | Check and open |
| --- | --- | --- |
| Windows x64 | XSIAR-Windows-x64 | Run `Get-FileHash .\XSIAR-Windows-x64.zip` in PowerShell, compare the hash and extract the entire ZIP. Open XSIAR.exe. |
| macOS Apple silicon | XSIAR-macOS-Apple-Silicon | Run `shasum -a 256 -c XSIAR-macOS-Apple-Silicon.zip.sha256`, extract and open XSIAR.app. |
| macOS Intel | XSIAR-macOS-Intel | Run `shasum -a 256 -c XSIAR-macOS-Intel.zip.sha256`, extract and open XSIAR.app. |
| Linux x64 | XSIAR-Linux-x64 | Run `sha256sum -c XSIAR-Linux-x64.tar.gz.sha256`, extract and run XSIAR/XSIAR in a desktop session. |

Keep the application folder intact. Do not bypass platform warnings. If your OS refuses unsigned software, use the source build in an isolated environment. Keep any old XSIAR installation separate.

## Build from source

Use Python 3.11 to 3.13, Rustup and the platform's Rust build tools. Download the [main source ZIP](https://github.com/s-i-a-r-r/xsiar/archive/refs/heads/main.zip) and open a terminal in the extracted repository. Use an empty Python virtual environment.

```sh
python -m pip install ".[gui,fido2,ssh]"
xsiar demo
xsiar gui
```

For a wheel without a compiler, install a compatible wheel from the [wheel workflow](https://github.com/s-i-a-r-r/xsiar/actions/workflows/wheels.yml) and its separately pinned desktop dependencies. See [build instructions](CONTRIBUTING.md).

## Protect a test file

1. In **Set up keys**, choose an empty private directory. Pick a passphrase, browser passkey or compatible USB security key and an expiry for each holder. Choose **Create keys**. You will create a signing password and enter it again to authorize the public bundles.
2. In **Protect a file**, select a sample file. The desktop fills in the signer and three public bundles from this session. If you restarted, select owner.xsign and all three .xpk files. Use the same file cipher you selected during setup.
3. Choose a fresh destination, confirm the warning and sign. The original stays readable. The .xs3 file is the encrypted copy.
4. In **Verify a file**, select the .xs3 file and your trusted owner.xverify. Choose the comparison option, original file and all .xsk files to check the bytes. A signature check alone verifies origin.
5. In **Open a file**, choose the .xs3, trusted signer and all .xsk files. Provide any original context and additional factor. Complete each prompt. Check the new file in its normal application.

![XSIAR setup with independent holder policies](docs/images/keys.png)

Keep owner.xsign private. Share owner.xverify through a trusted channel. Share .xpk bundles with the sender. Keep each .xsk with its intended holder and protect any extra copies. For mixed passkey clients after restarting, use the [CLI method list](docs/KEY_MANAGEMENT.md). Losing a required key, credential or extra passphrase permanently prevents access.

[Passkeys](docs/PASSKEYS.md) · [Command examples](docs/COOKBOOK.md) · [Integrate XCQE](docs/XCQE.md)
