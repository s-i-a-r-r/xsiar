# Command cookbook

Work in a private directory with disposable files and XSIAR installed from main. Choose fresh output names. A failed operation returns 1 without identifying an individual wrong key. Syntax errors return 2. Success returns 0.

## First run

```sh
xsiar system
xsiar demo
xsiar password --words 16
xsiar sign-keygen owner
xsiar enroll-group team
```

The password generator requires a private interactive terminal. The group command defaults to three browser passkeys. For software-only testing use `xsiar enroll-group team --member software@90d --member software@180d --member software@365d` instead. Keep the signer password separate from the recipient passwords.

## Protect, verify, compare and open

```sh
xsiar seal note.txt note.xs3 --to team/holder-01 --to team/holder-02 --to team/holder-03
xsiar inspect note.xs3
xsiar verify note.xs3 --trust owner
xsiar check note.xs3 --trust owner --key team/holder-01 --key team/holder-02 --key team/holder-03 --original note.txt
xsiar unseal note.xs3 copy.txt --trust owner --key team/holder-03 --key team/holder-01 --key team/holder-02
```

Verify checks both signatures. Check decrypts into private temporary storage, compares the digest to your original if supplied and discards the result. Unseal publishes a new file only after checking the entire packet. Inspect shows untrusted metadata.

- Add `--context invoice-42` consistently on seal, verify, check and unseal to bind a packet to application-supplied text. Context is public.
- Use `--passphrase` on seal, check and unseal for an additional file password. In batch mode use protected files and `--factor-file`. Never put a password in an argument.
- The CLI refuses unattended sealing unless `--i-understand-no-recovery` is present. Read the [access rule](NO_RECOVERY.md) before using it.
- To select AES-256-GCM, use `--suite aes256` when creating the bundles and when sealing. Use `--revocations current.xrv` for current signed local revocations.
- Use `--stream` to force the large-file profile and `--no-padding` to omit size padding. Streaming uses temporary space. A full disk can prevent publication.

## Sign a separate document

```sh
xsiar hash note.txt
xsiar sign note.txt note.sig --sign owner
xsiar verify-signature note.txt note.sig --trust owner
```

This detached signature covers the exact file bytes. It does not encrypt them or replace the mandatory signatures inside a sealed file.

## Store small signed packets

```sh
xsiar vault init files.sqlite
xsiar vault add files.sqlite --file note.xs3 --trust owner
xsiar vault list files.sqlite
xsiar vault get files.sqlite --index 1 --file exported.xs3 --trust owner
xsiar vault backup files.sqlite --file snapshot.sqlite
```

The local vault stores small signed packets, never keys. Give the original context on add and get. The host can observe the number and size of entries and remove or roll back the database. Keep the database in a controlled directory. Backing up a vault copies encrypted packets only.

## Distribute the work

Use `xsiar decapsulate-contribution --help` and `xsiar combine-contributions --help` for small packets. Independently authenticate the combiner’s bundle. Every holder must participate. The combiner sees individual contributions. See the [format](FORMAT.md#small-file-contributions).

[Key rotation](KEY_LIFECYCLE.md) · [Migration](MIGRATION.md) · [OpenSSH](SSH.md) · [XCQE](XCQE.md)
