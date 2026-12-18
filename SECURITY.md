# Security policy

XSIAR 0.4.0rc2 is a release candidate. The internal review covers implementation and packaging. Independent cryptographic review, platform signing and deployment approval remain open. Keep a separate working backup until you verify recovery.

## Which protection did you choose?

Armour protects a single file with either a passphrase or one hybrid recipient. The two-key requirement below applies only to split recovery. Filenames and sizes can disclose information. Pick a neutral output name before sharing a copy. Regular-file and timestamp checks catch common changes during reading, but cannot guarantee a snapshot on an untrusted or concurrently modified filesystem.

## Split recovery and key protection

- Require two independent recipient secrets to unwrap a root and authenticate a packet.
- Permit the loss of one file part. Part splitting is public erasure coding.
- Protect each local private key with a long passphrase, a verified device-derived secret, or both.
- Verify each chunk before staging it and publish the destination only after full verification.

## Important limitations

- **No implicit sender authentication.** Anyone with the three public keys can make a new packet. Verify recipient fingerprints out of band. Use a separate verified signature for origin. No replay protection or trusted timestamp is included.
- **Local custody.** Both private keys and the plaintext exist in one process. The design cannot withstand a compromised host, privileged local observer, malicious browser or two cooperating key holders. Python cannot guarantee memory erasure or constant-time control flow.
- **No forward secrecy or revocation.** Captured packets remain recoverable after a later compromise of two private keys. Changing a passphrase does not invalidate older key files.
- **Trusted key files.** Never open private-key files from strangers. The legacy PKCS#8 reader delegates password processing to the cryptographic backend. Untrusted inputs can cause resource exhaustion. The application is unsuitable as a decryption service.
- **Metadata.** Sizes, part numbers, packet digest and recipient fingerprints are public or recoverable. A part is not a secret share. Phase data is classical and copyable.
- **Passkeys.** See the [local browser trust boundary](docs/PASSKEYS.md). Short numeric PINs belong to the authenticator. Protect the local session and all backup copies.
- **Files.** Work in a private trusted directory. The CLI creates staged files and publishes each with an exclusive hard link. This prevents routine overwrites. A process crash, hostile directory changes or power loss can leave temporary files or incomplete output groups. Apply appropriate OS permissions, including Windows ACLs.

## Reporting a problem

Use **Security → Report a vulnerability** when private reporting is enabled on the repository. Otherwise request a private contact route from the maintainer without including sensitive details. Do not post keys, passphrases, PRF values, verification links, personal data or confidential samples. Include the release, Python and crypto backend versions, platform and a minimal artificial example. No public reporting address or support schedule is implied.

## SSH and single messages

Ordinary users and other processes with access to an unlocked SSH agent can request signatures. Use a private local socket and short lifetimes. Keep agent forwarding disabled for untrusted hosts. Exporting a key creates another way to use it with a separate password. Never upload a protected private key, an OpenSSH export or a shared secret. The XSIAR SSH identity is standard Ed25519 and does not acquire post-quantum security from the file module.

Single-message mode has no redundant copies or two-of-three policy. One lost secret can make the data unrecoverable. Retain separate protected backups and verify sender identity independently. The security of an application also depends on how it manages secrets, replay and user permissions.

## Armour and migration

Verify the recipient fingerprint through a trusted channel. Verify a separate signature against a pinned key on an immutable snapshot before opening third-party data. Any recipient public key permits arbitrary people to seal replacements. An attacker who controls both your signer lookup and your file can substitute both. An attacker can roll back an authentic file unless you track the latest version outside the storage system.

The Armour reader stages authenticated plaintext chunks in a private temporary file until the entire file passes. A crash can leave that temporary data on disk. Use a trusted encrypted working volume. Use `check` for a memory-only verification. File names, permissions, timestamps, directory structure, ACLs and external keys are outside the encrypted bytes. The vault records entry IDs and sizes. It accepts recognizable containers without authenticating them. Treat its SQLite database as trusted local input and authenticate exported entries separately.

Keep the migration format and current version in trusted application state. Legacy sources and backups remain usable with old credentials. A trusted digest must come from an independent source. A digest computed from a suspect export cannot establish its original authenticity. Avoid sharing credentials across applications. Prevent rollback and unauthorized writes in the calling service. See [capture](docs/CAPTURE.md) for the limits of writer authentication.
