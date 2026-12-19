# Importing old packets

Version 3 replaces the old 2-of-3 archive format with an all-keys-required packet. There is no automatic fallback. The isolated legacy-read command accepts an original XSIAR01! or XSIAR02! packet, or two XS-PART1 files via --part. Use the two corresponding historical encrypted PKCS#8 or password-protected XS-KEY02 keys. This command cannot write the old format.

1. Work in a private folder. Preserve the old archive and keys.
2. Run `xsiar legacy-read file.1.xsiar plain --part file.2.xsiar --key a.key --key b.key`. This writes authenticated plaintext. Protect it.
3. Generate new signed v3 identities and seal the exported file. Reopen with every v3 identity, verify the bytes and handle the plaintext according to your storage policy.

Framed archives, XSA, XSB, records and old device-protected keys require the original application to export plaintext first. Do not overwrite your only working installation.
