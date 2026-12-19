# Key lifecycle

Use `--expires never` (default), 1h, 1d, 7d, 30d, 90d, 180d, 365d, 730d or a UTC instant such as 2030-01-01T00:00:00Z at generation or rotation. Run `xsiar key-info alice` to see the deadline. Sealing checks local UTC against signed creation and expiration times. The exact deadline is expired. Only the explicit --allow-expired flag bypasses time checks. Old packets still open with all keys. The clock is local.

`xsiar rotate alice --out alice-new` signs a new public key linked to the previous fingerprint. Keep the old identity. Use rekey with all current private keys and all replacement public bundles. The original packet stays unchanged. To retire a key use `xsiar revoke alice --reason Retired --revocations list.xrv`. To extend the list use --previous-list list.xrv with a fresh output name. Each signed snapshot belongs to one signing owner. Supply the latest trusted snapshot to seal or rekey via --revocations. Revoked fingerprints cannot be overridden. An absent or stale list cannot report new revocations.

Policy applies to signed bundles. Low-level in-memory public keys do not carry dates. Suite fingerprints differ, so generate bundles for the selected suite. Expiry and revocation cannot disable copies already in other people's possession.
