# Symbolic checks for signed packets

The model asks whether an observer can learn the payload key under specified disclosures, and whether readers accept only what the trusted sender signed. It uses [ProVerif 2.05](https://bblanche.gitlabpages.inria.fr/proverif/) with ideal operations. The model is a separate description of [the protocol](DESIGN.md). It does not execute the Rust or Python implementation.

## Scope and results

A full local run on 20 December 2026 passed all three groups below. Check the [workflow for the exact commit](https://github.com/s-i-a-r-r/xsiar/actions/workflows/reference.yml) for later changes.

| Model | Full run | What a passing result establishes within that model |
| --- | ---: | --- |
| [Signed packet](../formal/packet.pv.in) | 32 cases, two or three holders | Payload key and sample message stay secret. Each verified tuple matches a sender event with the same suite, ordered fingerprints, header, commitment, length and ciphertext. An honest opening is reachable under each suite. |
| [Schedule](../formal/schedule.pv.in) | 527 cases, two through 32 holders | For every position in each group, disclosing every other contribution and the commitment leaves the derived key secret. This check starts with independent secrets and only models derivation. |
| [Commitment](../formal/commitment.pv) | One general symbolic query plus a reachability control | Two equal tags require the same candidate key and header even when the environment supplies the inputs. This follows from the ideal hash and MAC constructors. It gives no numerical collision bound. |

## What is modelled

The signed sender and reader can run repeatedly on a public channel. They use one fixed roster in canonical order, trusted public keys, a fixed profile, a fixed message size and a known context. The sender generates fresh encapsulation randomness, ephemeral secrets and a nonce. The model combines the ML-KEM and classical agreement outputs with the prefix, both transfer values and both public keys. Separate functions represent the labelled derivations for the root, payload and commitment.

The reader checks both signatures before deriving recipient contributions. It checks the commitment before opening. The correspondence includes the selected suite and exact ordered roster, so changes to either would violate the same assertion as a changed ciphertext. This is a non-injective correspondence. Replaying a valid packet is allowed.

The [generator](../formal/check.py) publishes the classical private halves, the ML-KEM private halves, or alternating halves. Other cases expose both halves for all but one holder and one half for that remaining holder, in each position. Each full case also discloses either the Ed25519 or the ML-DSA signing secret, keeping its counterpart private. Disclosures are fixed per model. They do not simulate adaptive compromise across rosters.

## Reproduce

From the checkout or extracted source distribution on Linux, use Python 3.11 or later, OCaml with ocamlopt, a C compiler, curl, tar and sha256sum. The [runner](../formal/run.sh) verifies the source archive digest before compiling in a temporary directory. It installs nothing globally.

```sh
bash formal/run.sh
bash formal/run.sh --full
```

Pushes and pull requests check 16 packet cases, eight schedules and the commitment. Scheduled checks, manual checks and publication use the full set. With an existing ProVerif 2.05 binary on PATH, run `python3 formal/check.py --full` offline.

The runner checks the exact query results. Each security assertion must hold. Each control must witness a reachable event. ProVerif prints the negation of reachability, so the expected result for these controls is false. Missing output, unexpected results, warnings, verifier failures and timeouts fail the job.

## Boundaries

The model assumes free constructors with no collisions, ideal signature checks, ideal encapsulation, role-specific agreement with matching outputs, ideal authenticated encryption, distinct derivation labels and unambiguous tuples. It does not establish computational security, numerical strength, correctness of byte encodings, canonical sorting or any guarantee about future computers.

It excludes implementation defects, timing and other side channels, compromised endpoints, trust provisioning, passkeys, hardware, storage, password factors, key lifecycle, stream framing, padding, contributions in transit, legacy migration and unsigned packets. The proposed XCQE phase-table envelope is outside the model. No security claim depends on it. Independent review should compare the combiner, all-holder schedule, packet format, signature composition and commitment to the actual code.
