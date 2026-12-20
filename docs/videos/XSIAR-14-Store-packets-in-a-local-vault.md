# 14 · Store packets in a local vault

[Watch 00:38](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-14-Store-packets-in-a-local-vault.mp4) · [Subtitles](XSIAR-14-Store-packets-in-a-local-vault.srt) · [Reference](../COOKBOOK.md) · [All guides](README.md)

This guide uses the non-streaming packet from guide 11. The local vault does not safeguard against database deletion or rollback.

### 00:00 · Create a vault

Choose a fresh path in a private folder. The vault stores small signed packets. Keep keys separate.

```sh
xsiar vault init files.sqlite
```

### 00:07 · Add a packet

Add the small packet from guide 11. If it has context, supply the exact context on add and get.

```sh
xsiar vault add files.sqlite --file note.xs3 --trust owner
```

### 00:13 · Find the item

Read the item number on the left. A new vault starts at 1. Packet counts and sizes are visible.

```sh
xsiar vault list files.sqlite
```

### 00:19 · Export one item

Use the listed number and a fresh path. The exported file is still encrypted.

```sh
xsiar vault get files.sqlite --index 1 --file exported.xs3 --trust owner
```

### 00:25 · Test the export

Verify the exported packet with every key and compare it to your original.

```sh
xsiar check exported.xs3 --trust owner --key a --key b --original note.txt
```

### 00:31 · Back up the vault

Store the snapshot separately. It contains packets only. Keep the required keys and credentials safe.

```sh
xsiar vault backup files.sqlite --file snapshot.sqlite
```

[All videos](README.md) · [Next guide](XSIAR-15-Collect-separate-contributions.md)
