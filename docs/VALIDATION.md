# XSIAR 0.7.0 validation

The [release](https://github.com/s-i-a-r-r/xsiar/releases/tag/v0.7.0) links to its exact verification run. The [Checks workflow](https://github.com/s-i-a-r-r/xsiar/actions/workflows/ci.yml) requires the Python 3.11–3.15 matrix on Linux, Windows and macOS, package checks, dependency scans and six native launcher jobs. Each launcher runs on its target architecture, opens Qt offscreen and exercises cached startup and recovery. The [registry workflow](https://github.com/s-i-a-r-r/xsiar/actions/workflows/release.yml) separately checks the two Python downloads and a clean public installation.

Desktop checks include a small window, automatic output suggestions, collision handling, comparison against the original, context reuse, incorrect credentials, cancellation and clearing a previous result. Verification uses generated data. Native dialogs, physical authenticators, platform signing and remote SSH login remain outside these checks.

The XCQE checks cover standalone import, file compatibility, key and part pairings, record profile separation, context changes and private-pipe input validation. The SQLite example rejects a row substitution.

The enrollment suite covers all 27 combinations of the three holder policies with simulated device responses. It tests each pair, duplicate IDs, unavailable factors, interruption, cancellation at each holder and existing output paths. The browser test uses virtual WebAuthn credentials to create a three-passkey set, verify all pairs and cancel a second set at B. Automated tests cannot verify independence of physical devices or synced accounts.

## Test procedures and earlier results

- Run `python -m unittest discover -s tests -v` from an installed wheel. The suite includes archived recovery vectors, all nine key and part combinations, envelope limits, migration checks and file-publication failure paths.
- Run `python tools/desktop_check.py` and `python tools/desktop_flows.py` in a Qt environment. The second script exercises all 37 distinct actions using generated inputs, simulated prompts and a substitute for the SSH-agent transport. It checks round trips, incorrect context, invalid signatures and cancellation. Native file dialogs and actual biometrics remain untested.
- `tools/browser_check.py` exercised registration, unlock, unsupported PRF and cancellation with a virtual authenticator on Chromium 160.0.8195.19. The OpenSSH format check verified import and export in both directions. The separate live agent test requires Unix sockets.
- `tools/armour_check.py` recovered 134,217,733 bytes and rejected one changed bit at each of 1,298 byte offsets in a small packet. This finite test does not establish cryptographic strength.
- `tools/stress/disk.py` passed the public file API with 5 GiB plus one byte and ChaCha20-Poly1305. SHA-256 and all restored bytes matched. The simulated size boundary, damaged last tag and truncation checks left no published or temporary output.
- The numerical simulator checked 625 mask choices, three loss positions and five basis inputs, plus five Fourier symbols per mask. It checks the ideal model. The actual file format uses XOR parity.

## Historical 1 TiB test

The 0.4.0a1 build processed 1,048,576 indexed chunks in one AES-256-GCM stream with an X-Wing recipient. The sender and receiver passed real ciphertext through a bounded memory queue. All recovered bytes and both SHA-256 digests matched in 986.52 seconds. Peak process RSS was 45.31 MiB. The historical record is a stream check, separate from a full-size physical disk test.

For a repeat, install the wheel on Linux and run `python tools/stress/stream.py`. A number after the script selects a smaller MiB count. The separate capacity script uses 64 MiB by default. Its optional full test needs an isolated volume with more than 3 TiB plus working space.

## Limits

Prior Scuttle v0 compatibility testing matched eight upstream examples. The local capture example checks application behavior without a live Go service. Platform and audit gaps are listed in [the review](AUDIT.md).
