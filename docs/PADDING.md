# Size padding

Padding is on by default. A single-message plaintext holds an eight-byte big-endian length, the data and zero bytes. The total is at least 256 bytes. Padmé rounds larger lengths into buckets as defined in [FORMAT](FORMAT.md). Sizes 0 and 248 both occupy 256 bytes before authentication. A size of 249 enters the next bucket. Small inputs can therefore have very high relative overhead. Padding alone never hides recipient count, identifiers, signatures or the occupied bucket.

The small-message API enforces a 16 MiB limit including padding. The CLI automatically streams larger inputs. Each full stream chunk adds an authentication tag. Only the final tail is padded. Use --no-padding or pad=False to expose the exact length. A stream may have at most 2^32 chunks in this profile. Available storage and filesystem limits also apply.
