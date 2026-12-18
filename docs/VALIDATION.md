# Validation record for XSIAR 0.4.0rc2

[GitHub Actions run 50274303023](https://github.com/s-i-a-r-r/xsiar/actions/runs/50274303023) verified the [published release](https://github.com/s-i-a-r-r/xsiar/releases/tag/v0.4.0rc2). The run completed 25 jobs successfully. The scheduled preview job was outside this run.

| Platform | Python 3.11 through 3.15 | Native launchers |
| --- | --- | --- |
| Ubuntu | 73 tests on each version | x64 and ARM64 |
| macOS | 73 tests on each version | Apple silicon and Intel |
| Windows | 70 tests on each version, three POSIX checks skipped | x64 and ARM64 |

Each native job checked download integrity, installation, Qt startup offscreen, cached launch and recovery. The Linux distribution job confirmed a live SSH agent signature and key expiry. Physical passkey devices, native file dialogs and remote SSH login remain untested. Local Linux tests also recovered an encrypted OpenSSH key across all 36 writer, reader, cipher and unlock combinations for 0.4.0a1, 0.4.0rc1 and 0.4.0rc2.

## PyPI installation

[Publication run 50324369946](https://github.com/s-i-a-r-r/xsiar/actions/runs/50324369946) published the [wheel and source distribution](https://pypi.org/project/xsiar/0.4.0rc2/#files). Both downloads matched the GitHub files byte for byte. PyPI lists the GitHub workflow `s-i-a-r-r/xsiar/.github/workflows/release.yml` and environment `pypi` for both artifacts. See [release hashes](RELEASE.md).

A fresh Linux x64 installation from the public index with the GUI, SSH and capture extras passed `pip check`, 73 tests, all 34 offscreen desktop operations and all nine demo recoveries. Credential prompts and agent transport were simulated in the desktop test. The separate integration job used a real temporary OpenSSH agent.

## Checks

- Run `python -m unittest discover -s tests -v` from an installed wheel. The suite includes archived recovery vectors, all nine key and part combinations, envelope limits, migration checks and file-publication failure paths.
- Run `python tools/desktop_check.py` and `python tools/desktop_flows.py` in a Qt environment. The second script exercises all 34 actions using generated inputs, simulated prompts and a substitute for the SSH-agent transport. It checks round trips, incorrect context, invalid signatures and cancellation. Native file dialogs and actual biometrics remain untested.
- `tools/browser_check.py` exercised registration, unlock, unsupported PRF and cancellation with a virtual authenticator on Chromium 160.0.8195.19. The OpenSSH format check verified import and export in both directions. The separate live agent test requires Unix sockets.
- `tools/armour_check.py` recovered 134,217,733 bytes and rejected one changed bit at each of 1,298 byte offsets in a small packet. This finite test does not establish cryptographic strength.
- `tools/stress/disk.py` passed the public file API with 5 GiB plus one byte and ChaCha20-Poly1305. SHA-256 and all restored bytes matched. The oversized input and header, damaged last tag and truncation checks left no published or temporary output.
- The numerical simulator checked 625 mask choices, three loss positions and five basis inputs, plus five Fourier symbols per mask. It checks the ideal model. The actual file format uses XOR parity.

## Historical 1 TiB test

The 0.4.0a1 build processed 1,048,576 indexed chunks in one AES-256-GCM stream with an X-Wing recipient. The sender and receiver passed real ciphertext through a bounded memory queue. All recovered bytes and both SHA-256 digests matched in 986.52 seconds. Peak process RSS was 45.31 MiB. The transfer loop is unchanged in this candidate. The historical record is a stream check, separate from a full-size physical disk test.

For a repeat, install the wheel on Linux and run `python tools/stress/stream.py`. A number after the script selects a smaller MiB count. The separate capacity script uses 64 MiB by default. Its optional full test needs an isolated volume with more than 3 TiB plus working space.

## Limits

Prior Scuttle v0 compatibility testing matched eight upstream examples. The local capture example checks application behavior without a live Go service. Platform and audit gaps are listed in [the review](AUDIT.md).
