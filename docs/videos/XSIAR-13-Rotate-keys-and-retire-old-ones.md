# 13 · Rotate keys and retire old ones

[Watch 00:39](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-13-Rotate-keys-and-retire-old-ones.mp4) · [Subtitles](XSIAR-13-Rotate-keys-and-retire-old-ones.srt) · [Reference](../KEY_LIFECYCLE.md) · [All guides](README.md)

Run this after the other examples using `a` and `b`. Distribute your new signed list and use it for subsequent writes. Retain the original keys for historical files.

### 00:00 · Review the deadline

Start with guide 11. Check the current fingerprint and expiry. Expiry limits new use. Keep the old key.

```sh
xsiar key-info a
```

### 00:07 · Issue a replacement

Sign a linked replacement with owner. Confirm the new fingerprint with its holder.

```sh
xsiar rotate a --out next --expires 365d
```

### 00:13 · Write a new packet

Unlock the original with a and b. Select next and b as new recipients. Leave the old packet untouched.

```sh
xsiar rekey note.xs3 renewed.xs3 --trust owner --key a --key b --to next --to b
```

### 00:20 · Test the new pair

Compare with the original using the replacement keys. Preserve older keys for older packets.

```sh
xsiar check renewed.xs3 --trust owner --key next --key b --original note.txt
```

### 00:26 · Publish a signed list

Give senders the latest signed list. To extend it, use --previous-list and a new output name.

```sh
xsiar revoke a --reason Retired --revocations current.xrv
```

### 00:32 · Use the list

Supply the current list when sealing or rekeying. Revocation cannot recall files already distributed.

```sh
xsiar seal note.txt fresh.xs3 --to next --to b --revocations current.xrv
```

[All videos](README.md) · [Next guide](XSIAR-14-Store-packets-in-a-local-vault.md)
