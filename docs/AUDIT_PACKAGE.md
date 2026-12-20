# Review package for XSIAR

**Review requested. No independent assurance has been issued.** Record the exact repository revision, compiler, target, test inputs and build environment before starting. Rebuild in isolation using [the release instructions](RELEASE.md). Do not use live credentials or personal files.

## Scope

| Review area | Source and questions |
| --- | --- |
| Protocol | [Wire layout](FORMAT.md), [design](DESIGN.md), [threat model](THREAT_MODEL.md) and [native implementation](../rust/xsiar-core/src/lib.rs). Review the hybrid combiner, canonical all-recipient key schedule, commitment, profile separation, authenticated streaming, padding and both signatures. |
| Applications | [XCQE](XCQE.md), [bindings](../rust/xsiar-py/src/lib.rs), [desktop](../src/xsiar/gui.py) and [CLI](../src/xsiar/cli.py). Evaluate recipient selection, signer trust, context management, secret lifetime, output staging and generic errors. |
| Keys | [Management](KEY_MANAGEMENT.md), [expiry and revocation](KEY_LIFECYCLE.md), [passkey controls](PASSKEYS.md) and [no recovery](NO_RECOVERY.md). Check signed metadata, provider behavior, host assumptions and the local policy boundary. |
| Compatibility | [Migration](MIGRATION.md), [fixtures](../tests/vectors/README.md) and [validation](VALIDATION.md). Confirm that older importers are explicit, isolated and never selected after a current packet fails verification. |
| Build | [Review inventory](../supply-chain/README.md), [CI](../.github/workflows/reference.yml), [desktop packaging](../.github/workflows/desktop.yml) and [wheel checks](../.github/workflows/wheels.yml). Independently evaluate the archive origins, reviews and provenance. |

## Evidence boundaries

The [internal review](SELF_REVIEW.md) records functional checks only. Differential cases, known-answer samples, parser fuzzing and successful builds cannot establish protocol security. The [symbolic checks](FORMAL.md) cover idealized signed packets with two or three holders, derivation for every supported roster size and a separate commitment property. The physical-device matrix, platform signing, outstanding dependency reviews and cross-host reproducibility are open. No future experimental envelope or age interoperability is covered.

Use the [private reporting channel](../SECURITY.md) for concerns. Include a version, expected and observed behavior, the affected component and a minimal synthetic test. Do not attach real passkey URLs, keys, account data, production packets or secrets.
