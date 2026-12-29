# XSIAR Pocket release evidence

Record the exact source revision, APK SHA-256, certificate SHA-256, device model, Android version, ABI, date and tester. Use synthetic data. Never include a password, kit, personal document, token or device serial number.

| Check | Passing evidence | Physical ARM64 |
| --- | --- | --- |
| Installation | Verified package name, version, expected certificate, APK digest and cold start | Untested |
| Offline | Airplane mode, built-in check succeeds twice after a force-stop | Untested |
| Key storage | Create a kit locally, confirm readback, copy to a second private folder, restore with that copy | Untested |
| File handling | Empty, binary and 4 MiB markers restore byte for byte. Reject 4 MiB plus one byte | Untested |
| Authentication | Wrong password, unrelated kit, truncated packet and modified signature offer no save dialog | Untested |
| Python exchange | Verify both directions using the library example, compare file hashes | Untested |
| Interrupted work | Cancel both pickers, rotate, lock, kill and reopen. No automatic plaintext output or persisted password | Untested |
| Storage failure | On a disposable test volume simulate insufficient space and revoke access. No false success. Recheck original files | Untested |
| Local exposure | Check recents, screenshots, app logs, backup settings and process arguments with synthetic markers | Untested |
| Upgrade | For subsequent releases, verify the previous installation upgrades in place and old files still open | First release |

## Release controls

- Run the complete native dependency review against the release lock and inspect the mobile target inventory. A passing compilation does not resolve missing reviews.
- Build a release candidate from the tested commit. Use an independent, backed-up XSIAR Android key in a protected signing environment. Keep credentials outside source, job output and uploaded artifacts.
- Verify the APK signature and expected certificate fingerprint with `apksigner verify --verbose --print-certs`. Check ZIP alignment and the final APK SHA-256. Run the physical tests against these bytes before publication.
- Attach only the approved signed APK, checksum, certificate fingerprint and revision to a stable release. A new build requires fresh evidence.

For failures, record which step failed, the OS version and a minimal synthetic reproduction. Leave unresolved results open.
