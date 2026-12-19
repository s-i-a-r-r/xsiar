# XSIAR 0.7.0 implementation review

19 December 2026

## Release decision

Version 0.7.0 is a software release. Deployment approval and independent review remain open. This review covers the implementation and its packaging. The authoring environment also performed the review, so it cannot supply independent assurance.

## Changes checked

| Area | Change | Verification |
| --- | --- | --- |
| XCQE | Separate the record profile and authenticate a mandatory external binding. | Wrong row, missing context, profile substitution, standalone interoperability and repair |
| Three-holder setup | Keep the key envelope format and enforce each selected policy. Reject reused credential IDs in the set. | Mixed-policy recovery, interrupted enrollment and simulated WebAuthn checks. Physical devices still require testing. |
| Split recovery | Authenticate stream identity, order and length. | Frame extraction, reordering, truncation, altered phase data and all nine pairings |
| File input | Check the open file and its path for changes. Reject final-component symbolic links. | Replacement, mutation during verification, symlink and failed disk sync cases |
| Vault | Build new databases and backups in a private staging directory. Check the database and link the result only on success. | Damaged database, existing output, normal backup and retrieval |
| Device access | Reject malformed response shapes, ambiguous required headers and an all-zero provider secret. | Loopback tests and Chromium virtual authenticator |
| Migration | Reject a rotation to the original ML-KEM identity. | Same-key rejection and fresh-key recovery |
| Signing keys | Change protection without generating a new signing identity. | Verify with the same public key and reject the old password on the new file |
| Desktop | Disable undo history in the message box, bound pasted packet size and prevent overlapping workers. | Qt form and operation checks with simulated prompts |
| SSH | Restrict the environment passed to ssh-add. Keep secret key data on standard input and set a bounded lifetime. | Subprocess assertions and independent OpenSSH file interchange |

The output checks assume a trusted private directory. They cannot protect an application running on a compromised computer or guarantee secure deletion after a crash. Relocking creates a new protected copy. All previous copies retain their original access policy.

## Review notes

Large split files use a new authenticated frame domain. Small split packets keep their version 2 layout. Armour retains its layout with an expanded length range. The custom split construction, simulated phase encoding, hybrid composition and key recovery policy still require an independent specialist review. No additional secrecy claim rests on simulation. Public-key encryption alone cannot identify a sender. Verify a detached signature and pin the signer independently.

Bandit identified the subprocess import and the ssh-add call in the SSH adapter. Both remain visible in the report. This adapter resolves the executable in system directories, passes an argument list without a shell, validates the lifetime and suppresses subprocess output. The caller must trust the selected agent socket. The [Linux integration job](https://github.com/s-i-a-r-r/xsiar/actions/runs/50274303023/job/155064263809) confirmed a signature and expiry with a temporary SSH agent. Remote SSH login remains unverified.

The runtime advisory scan covers the seven pinned Python dependencies and uv. Its scope excludes the host OS, transitive native libraries bundled inside wheels, firmware, the browser and any build dependencies installed while compiling from source. A clean advisory scan only describes the databases and versions checked at the time.

## Deployment checks

1. Check the [CI matrix and six native offscreen results](VALIDATION.md). Exercise interactive startup, physical passkey providers, lost-device recovery and Windows file permissions on the devices intended for deployment.
2. Sign the release artifacts with a verified publisher identity. Apply platform signing and notarization where applicable. Publish checksums independently. A checksum inside an archive alone cannot authenticate its publisher.
3. Obtain independent cryptographic and implementation review. Address findings and rerun regressions. Agree on backup custody, incident response, recovery exercises and deployment-specific permission controls.
4. Test actual storage capacity, interrupted writes and recovery on the intended volume. Retain separate verified backups. Full 1 TiB disk persistence has not been tested.

See [validation](VALIDATION.md) for measured results and [security policy](../SECURITY.md) for scope.
