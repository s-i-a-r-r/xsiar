# XSIAR feature checklist

This checklist describes main and the scope of the available tests. Check the exact commit in [GitHub Actions](https://github.com/s-i-a-r-r/xsiar/actions). The current PyPI installation and the source on main can differ. Use disposable data during validation.

## Distribution scope

The portable Python package uses cryptography 51.0.1 and the reference protocol implementation. It excludes the custom native extension. Check [portable package CI](https://github.com/s-i-a-r-r/xsiar/actions/workflows/portable.yml) separately from the native build. Python does not guarantee memory erasure. A PyPI publication does not approve the Rust implementation, sign native installers or certify device support.

## What works locally

| Requirement | Available behavior | How to check |
| --- | --- | --- |
| Start without equipment | Three local passphrases by default in the desktop. Select 2 to 32 keys. Temporary self-test needs no setup. | [Start here](../START-HERE.md) |
| All keys required | Every selected recipient is required. An optional extra passphrase is additional. Losing one key permanently prevents opening the file. | [Key management](KEY_MANAGEMENT.md) and [no recovery](NO_RECOVERY.md) |
| File protection | Hybrid ML-KEM-1024 and X25519, two signatures, two standard cipher options, authenticated context, commitment and padding. | [Format](FORMAT.md) and [design](DESIGN.md) |
| Large files | Chunked processing and staged output. Space and protocol limits apply. A 1.5 GiB local comparison passed. No 1 TiB claim. | [Validation](VALIDATION.md) |
| Mixed keys | Each holder can use a local passphrase or a compatible browser or USB passkey. Different methods work after relaunch. The CLI also exposes NFC with optional dependencies. | [Passkey guide](PASSKEYS.md) |
| Key lifecycle | Per-holder expiry, signed bundles, revocation snapshots, rotation and rekey. Lifecycle administration uses the CLI. | [Lifecycle](KEY_LIFECYCLE.md) |
| Migration | Preserve the exact bytes of an exported key or token. Explicit readers cover selected older encrypted formats. Non-exportable credentials stay with their provider. | [Supported formats](MIGRATION.md) |
| Integrations | Standalone XCQE, native Python package, stream and record APIs, SQLite example and Node bridge. Remote contributions require a trusted combiner and small packets. | [Standalone](STANDALONE.md) and [integration](XCQE.md) |
| Protocol checks | Symbolic checks for signed packets with two and three holders, the key schedule for 2 to 32 holders and the commitment. | [Scope and reproduction](FORMAL.md) |
| Downloads | Main builds have a Sigstore verification workflow. Check that the exact run finished successfully. | [Verify downloads](RELEASE.md#signed-build-provenance) |

## Package and license checks

[License checks](https://github.com/s-i-a-r-r/xsiar/actions/workflows/license.yml) · [Release package checks](https://github.com/s-i-a-r-r/xsiar/actions/workflows/wheels.yml) · [What each check covers](RELEASE.md#reading-the-badges)

## Limits and outstanding work

- Browser automation uses virtual authenticators. Simulated USB tests exercise the client code. A physical authenticator, NFC reader and platform-specific biometric flows still need hands-on tests.
- Windows Authenticode, Apple Developer ID signing and notarization require provisioned identities. GitHub provenance covers build origin. The OS can still warn or block launch.
- The native workspace has 113 outstanding dependency reviews. An unmaintained transitive dependency remains in the lock, outside the five default wheel build graphs. The separate XCQE distribution uses the Python reference and a pinned cryptography dependency. It does not clear native release checks. See the [review register](../supply-chain/README.md).
- Full packet modelling beyond three holders, complete conformance-vector coverage, cross-host reproducibility, hardware-resident PKCS#11, PIV and TPM key agreement, the P-256 suite and the age plugin remain open. No independent audit has been performed.
- The proposed experimental formula envelope is absent. No custom cipher or century-long security guarantee is claimed. XSIAR credentials do not enroll you into Google, Apple or other accounts. No location tracking or device similarity test authorizes access.
- The all-keys rule supersedes older split-file behavior. Historical readers exist only for migration. The current application does not offer partial-key access.
