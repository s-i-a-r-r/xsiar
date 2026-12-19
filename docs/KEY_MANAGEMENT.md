# Key management

All recipient keys are required. Losing one means losing access forever. Preserve each individual key in a different secure location under its owner's control. Each extra copy increases exposure. Keep file passwords separate and test the entire process on disposable data before trusting it.

A signer has a secret .xsign and a public .xverify. Independently authenticate the latter. A recipient has a private-use .xsk and a signed public .xpk. Share only the public bundle. An owner certifies it using a signing pair. The CLI looks for owner.xsign unless you specify --sign. A separate owner supplies a trusted .xverify with --owner on seal. Check fingerprints via a different trusted channel.

The private-use file embeds the signed public bundle. Software identities store only an encrypted seed after that bundle. Passkey identities store only a public descriptor. Protect that metadata too. On POSIX use mode 0600 for private files and password files. On Windows use a private directory with appropriate ACLs. Never upload private keys or passphrase files for help.
