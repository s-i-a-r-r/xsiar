# XSIAR 0.4.0

Extract the [desktop ZIP](https://github.com/s-i-a-r-r/xsiar/releases/download/v0.4.0/XSIAR-0.4.0.zip) and open the matching program in the XSIAR folder. On Linux or macOS, start it in a terminal if your file manager does not launch executables. For example, run `./XSIAR-Linux-x64` from this directory.

| System | Launcher | Requirements |
| --- | --- | --- |
| Windows, most Intel or AMD PCs | XSIAR-Windows-x64.exe | 64-bit Windows |
| Windows on ARM | XSIAR-Windows-arm64.exe | Native ARM64 |
| Linux on Intel or AMD | XSIAR-Linux-x64 | glibc 2.34+, a desktop session and Qt system libraries |
| Linux on ARM | XSIAR-Linux-arm64 | glibc 2.39+, a desktop session and Qt system libraries |
| Mac with Apple silicon | XSIAR-macOS-arm64 | macOS 14+ |
| Intel Mac | XSIAR-macOS-x64 | macOS 14+, Xcode command line tools, Rust, pkg-config and OpenSSL development files |

The applications are unsigned. See the [test record](https://github.com/s-i-a-r-r/xsiar/blob/v0.4.0/docs/VALIDATION.md). The Intel Mac launcher has to compile cryptography and bcrypt locally because their pinned versions have no Intel Mac wheels. Follow your operating system’s security policy. Do not disable protection to run an untrusted binary.

## First launch

The launcher contains XSIAR. It downloads a checksum-pinned copy of uv from PyPI and uses it to install CPython 3.12.16 and the listed Python dependencies. This needs internet access to GitHub, its release asset hosts and PyPI. Allow setup to finish. No administrator rights or global Python installation are required for the binary-wheel targets. The app does not upload your files. Subsequent launches reuse the installed environment. Updates require a new build.

Use a private account directory. Linux and macOS store the runtime under `~/.xsiar-desktop`. Windows uses `%LOCALAPPDATA%\.xsiar-desktop`. Keep your files and keys outside that directory. If installation was interrupted, first close all launcher processes, then rename only the affected version directory and relaunch. Never delete a directory containing personal keys or data.

## Verify a file

1. Open **Armour** and select a small file you can replace.
2. Review the suggested `.xsa` filename. Pick a neutral name if the original filename is sensitive. Leave **Recipient key** empty to use a unique passphrase of at least 15 characters. Keep the passphrase and any optional context text separately.
3. Click **Add Armour**, then **Set up verification**. Check both paths. For a recipient, select the matching private `.xhkey` file. Click **Verify without saving** and complete the prompt. Check that the contents match.
4. Select **Remove Armour**, choose your encrypted file and restore to a fresh filename in a private folder. Use the same context. Open the result in its usual app. If the input was already encrypted, its original credentials still apply.

Keep a separate backup. Lost credentials can make recovery impossible. Independent cryptographic review is pending.

## Terminal and Python

Pass `demo`, `--help` or an XSIAR command to the launcher. For a separate Python installation, use Python 3.11 through 3.15 in an activated virtual environment.

```sh
python -m pip install "xsiar[gui,ssh,capture]==0.4.0"
python -m xsiar demo
python -m xsiar gui
```

[More examples](https://github.com/s-i-a-r-r/xsiar/blob/v0.4.0/docs/COOKBOOK.md) · [Security](https://github.com/s-i-a-r-r/xsiar/blob/v0.4.0/SECURITY.md)
