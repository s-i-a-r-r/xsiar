# 15 · Collect separate contributions

[Watch 00:37](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-15-Collect-separate-contributions.mp4) · [Subtitles](XSIAR-15-Collect-separate-contributions.srt) · [Reference](../FORMAT.md) · [All guides](README.md)

Use a different private folder for each participant. Give the holders the same packet, independently authenticated `owner.xverify` and signed `hub.xpk`. Only the combiner needs `hub.xsk`.

### 00:00 · Choose a combiner

Use the small packet from guide 11. A trusted combiner creates a separate key. Confirm its fingerprint independently.

```sh
xsiar keygen hub
xsiar key-info hub
```

### 00:08 · Check the sender

Each holder verifies the same packet and the combiner’s signed public bundle. Streaming packets are unsupported.

```sh
xsiar verify note.xs3 --trust owner
```

### 00:15 · Holder A contributes

Holder A unlocks only a. The owner flag pins the signer of the hub bundle. Send a.part securely to the combiner.

```sh
xsiar decapsulate-contribution note.xs3 a.part --trust owner --key a --to hub --owner owner
```

### 00:22 · Holder B contributes

Holder B repeats the step with b. Each holder keeps their private key. The combiner sees all contributions.

```sh
xsiar decapsulate-contribution note.xs3 b.part --trust owner --key b --to hub --owner owner
```

### 00:29 · Combine the set

The combiner supplies the complete set and unlocks hub. Protect the restored plaintext and all contribution files.

```sh
xsiar combine-contributions note.xs3 joined.txt --trust owner --key hub --contribution a.part --contribution b.part
```

[All videos](README.md) · [Next guide](XSIAR-16-Migrate-older-encrypted-files.md)
