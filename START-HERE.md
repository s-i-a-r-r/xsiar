# XSIAR 0.4.0rc2

Extract the entire archive. Open the matching program in `release/desktop`. On Linux or macOS, start it in a terminal if your file manager does not launch executables. For example, run `./release/desktop/XSIAR-Linux-x64` from this directory.

| System | Launcher | Requirements |
| --- | --- | --- |
| Windows, most Intel or AMD PCs | XSIAR-Windows-x64.exe | 64-bit Windows |
| Windows on ARM | XSIAR-Windows-arm64.exe | Native ARM64 |
| Linux on Intel or AMD | XSIAR-Linux-x64 | glibc 2.34+, a desktop session and Qt system libraries |
| Linux on ARM | XSIAR-Linux-arm64 | glibc 2.39+, a desktop session and Qt system libraries |
| Mac with Apple silicon | XSIAR-macOS-arm64 | macOS 14+ |
| Intel Mac | XSIAR-macOS-x64 | macOS 14+, Xcode command line tools, Rust, pkg-config and OpenSSL development files |

The applications are unsigned. All six launchers passed [automated startup and recovery tests](https://github.com/s-i-a-r-r/xsiar/actions/runs/50274303023) on native GitHub runners with Qt in offscreen mode. The Intel Mac launcher has to compile cryptography and bcrypt locally because their pinned versions have no Intel Mac wheels. Follow your operating system’s security policy. Do not disable protection to run an untrusted binary.

## First launch

The launcher contains XSIAR. It downloads a checksum-pinned copy of uv from PyPI and uses it to install CPython 3.12.16 and the listed Python dependencies. This needs internet access to GitHub, its release asset hosts and PyPI. Allow setup to finish. No administrator rights or global Python installation are required for the binary-wheel targets. The app does not upload your files. Subsequent launches reuse the installed environment. Updates require a new build.

Use a private account directory. Linux and macOS store the runtime under `~/.xsiar-desktop`. Windows uses `%LOCALAPPDATA%\.xsiar-desktop`. Keep your files and keys outside that directory. If installation was interrupted, first close all launcher processes, then rename only the affected version directory and relaunch. Never delete a directory containing personal keys or data.

## Verify a file

1. Open **Armour** and select a small file you can replace.
2. Choose a new output filename ending in `.xsa`. Leave Recipient key blank to use a long, independent passphrase. Save that phrase separately.
3. Click **Add Armour**. Choose **Verify without saving** and provide the .xsa and its original file for comparison.
4. Choose **Remove Armour** to restore a new copy. Check the copy before depending on it. If the input was encrypted already, its original credentials still apply.

### Using the development checkout

In the source build, selecting a file suggests a new `.xsa` name. Choose a neutral name if the original filename is private. After **Add Armour**, click **Set up verification**. Check the two paths, supply the matching private key only if you encrypted for a recipient, then click **Verify without saving**. Your passphrase is requested again. Keep any optional context text for future recovery.

## Terminal and Python

Pass `demo`, `--help` or an XSIAR command to the same launcher. With Python 3.11 through 3.15, install the wheel from the extracted directory in an activated virtual environment.

```sh
python -m pip install "./dist/xsiar-0.4.0rc2-py3-none-any.whl[gui,ssh,capture]"
python -m xsiar demo
python -m xsiar gui
```

The GitHub source checkout omits built files. From source, install `".[gui,ssh,capture]"` instead. See [the README](README.md), [audit results](docs/AUDIT.md) and [release instructions](docs/RELEASE.md).
