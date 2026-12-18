# Recovery checklist

Keep the original intact. Record which release created your files, the public fingerprints and where the three independent holders keep their keys. Keep that inventory separate from the keys. Never record secrets or browser verification links in the inventory.

## After creating a backup

1. Keep each encrypted part in a separate location. Protect at least two keys with device verification if every pair should require it. Avoid a single synced passkey account controlling all three.
2. Run `xsiar verify a.1.xsiar a.3.xsiar alice.key carol.key`. The command authenticates and decrypts in memory without writing plaintext. Check the byte count. Repeat for the other pairs with consent from their holders.
3. Recover a disposable sample into a new private directory. Compare it byte for byte with the source. A valid packet alone cannot establish who made it.
4. Preserve the original version and release checksums. Rehearse recovery before OS, browser, authenticator or library upgrades. Do not delete working copies.

## If a part disappears

```bash
xsiar repair restored.2.xsiar a.1.xsiar a.3.xsiar
xsiar verify a.1.xsiar restored.2.xsiar alice.key carol.key
```

Repair returns the precise absent part, using internal indices rather than filenames. It requires no keys. Checksum validation cannot detect a deliberately replaced packet with a freshly calculated checksum. Verify with keys. If a part is corrupt, try the two other intact parts instead. One remaining part is insufficient.

## If a key or authenticator disappears

Use the other two holders to recover the original file. Generate a new independent third key, verify the public fingerprint, then create a new packet and test it. Losing two holders prevents recovery. There is no master key or reset service.

If the original credential still works, use `xsiar relock alice.key replacement.key --protect both`. Test the replacement and check the public fingerprint against the inventory. Relocking leaves the original key valid. It does not mitigate theft of an old key. Rotate compromised keys by creating an entirely new set and re-encrypting the data. Old packets cannot be revoked.

## Maintenance schedule

The repository includes monthly compatibility tests and dependency checks. They only run when GitHub Actions is enabled and the workflow is active. A maintainer should review failures, proposed dependency changes and project links each month. Check Python support policy and run a physical device recovery exercise each quarter. Repeat before removing an old device. CI cannot determine whether a user's specific passkey provider will keep working.
