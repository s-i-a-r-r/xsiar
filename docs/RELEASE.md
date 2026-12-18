# XSIAR 0.5.0 downloads

[GitHub release](https://github.com/s-i-a-r-r/xsiar/releases/tag/v0.5.0) · [PyPI](https://pypi.org/project/xsiar/0.5.0/) · [Checks](VALIDATION.md)

Download **XSIAR-0.5.0.zip** and **SHA256SUMS.txt** from the release. Compare the entire SHA-256 value for the ZIP before extracting. A matching checksum detects accidental changes. The desktop launchers are unsigned.

| Platform | Command |
| --- | --- |
| Windows PowerShell | `Get-FileHash .\XSIAR-0.5.0.zip -Algorithm SHA256` |
| macOS | `shasum -a 256 XSIAR-0.5.0.zip` |
| Linux | `sha256sum XSIAR-0.5.0.zip` |

After extraction, open **START-HERE.txt**. Each launcher contains the checked wheel. The source archive and Python wheel are separate downloads.

## Publication

The GitHub release job waits for all required checks, tests the desktop archive and verifies the release downloads. The registry job checks the original release files against pinned hashes and the source commit. It installs the wheel in isolation and runs the suite before publishing through the PyPI trusted publisher. Only the publishing job can request an identity token. The confirmation job compares the public hashes and tests a fresh installation.

For future releases, update the version, notes, checks and publication pins. Keep Git tags and registry history. Older GitHub release downloads are being retired in favor of the latest release. Keep credentials out of the repository.
