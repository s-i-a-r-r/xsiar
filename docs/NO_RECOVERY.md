# No recovery by design

> No recovery. Every recipient key and any extra passphrase are required. Losing one permanently loses the data.

This applies to every v3 packet. No emergency code, override or additional recipient is available. With three recipients, you need all three. Owners decide whether to make separate offline copies of individual keys. Every extra copy is another secret to protect. A passkey descriptor contains no private key and cannot replace a lost authenticator. A passphrase factor is required in addition to the recipient keys.

Expect this notice once on every CLI seal or rekey. Interactive users type YES. Batch use requires `--i-understand-no-recovery`. Inspect shows the number required. Verify with a pinned signer before trusting metadata.
