# XSIAR Treasure • offline challenge template

**Draft. No contest is open and no prize is promised.** The purpose is reproducible independent assessment of a specific file. A period with no successful claims cannot establish security.

## Organizer rehearsal

On a trusted offline test machine, use a new empty private working directory. Do not reuse any production keys. Use independent long random credentials. The example below needs a compatible local passkey. Choose phrase on a headless test machine.

```bash
xsiar hybrid-keygen owner --protect both
xsiar sign-keygen author --protect both
xsiar challenge owner.xhkey treasure
xsiar sign treasure.json author.xskey treasure.sig
xsiar hash author.xspub
xsiar verify-signature treasure.json author.xspub treasure.sig
xsiar check treasure.xsa --identity owner.xhkey --context XSIAR/treasure/v1
```

The generator encrypts exactly 32 random bytes and checks recovery in memory against a temporary sample before it publishes files. The temporary source is on disk during creation. Use encrypted private storage. Keep the dedicated private reader and signer in a separate protected location. Never share a working directory. If private keys, temporary files or the answer leak, withdraw that round.

| Public allowlist | Contents |
| --- | --- |
| treasure.xsa | Armour packet only |
| treasure.xhpub | Public hybrid recipient |
| treasure.json | Context, version, commitment and hashes |
| treasure.sig and author.xspub | Detached manifest signature and public signer |

Announce the signer SHA-256 through a separate authenticated channel. Verify the signature and both file hashes against the pinned manifest before judging. Publishing a replacement key with a changed manifest does not prove continuity.

## Exact success condition

Submit the original 32-byte value as 64 hexadecimal characters privately with a reproducible explanation. Case does not matter. The commitment is SHA-256 over ASCII XSIAR/treasure/v1 followed by the **raw** SHA-256 digest of treasure.xsa and the **raw** 32 answer bytes. No separators or trailing newline. Run `xsiar judge treasure` and enter the answer at the hidden prompt. The judge checks the packet and commitment. Signature validation is separate. The owner can privately recover the sample with unarmour using the same context and identity. Never include an actual answer in a public issue or bundle.

## Before announcing a reward

Fill in the organizer, scope, version, dates with time zone, eligibility, amount and currency, funding, private contact, dispute procedure, duplicate policy and disclosure timetable. Obtain an independent review of rules and an external recovery rehearsal. This template does not announce a prize.

> XSIAR Treasure invites offline analysis of the supplied synthetic packet. A claim must reproduce the committed answer and explain the finding on that exact packet. Work only with the public files and your own isolated tools. Do not access accounts, systems, networks, private keys or people. No social engineering, service disruption, credential collection or live-target testing. Submit privately through the announced channel. Report unrelated software defects separately under the security policy.

A valid answer is evidence about that sample. An implementation failure, accidental disclosure and a failure of a cryptographic primitive are different findings. Preserve evidence, suspend affected releases, reproduce independently and publish a correction before making broader claims.
