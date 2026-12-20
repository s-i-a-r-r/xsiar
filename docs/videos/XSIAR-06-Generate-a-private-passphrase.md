# 06 · Generate a private passphrase

[Watch 00:36](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-06-Generate-a-private-passphrase.mp4) · [Subtitles](XSIAR-06-Generate-a-private-passphrase.srt) · [Reference](../KEY_MANAGEMENT.md) · [All guides](README.md)

### 00:00 · Work in private

Stop screen sharing and open Passphrases. Generate a different secret for each key.

### 00:06 · Choose words

Choose Random words and a separator. Start with 16 words. The range is 8 to 64.

### 00:12 · Choose characters

For a character limit, choose Random characters. Set the length and include letters or symbols.

### 00:18 · Create one secret

Select Generate. Store the result privately before leaving this page or changing a setting.

### 00:24 · Clear the field

Select Clear result or wait 60 seconds. Clipboard copies remain. The example result is masked.

### 00:30 · Use a private terminal

Run one command in a private interactive terminal. The result can remain in terminal scrollback.

```sh
xsiar password --words 16 --separator hyphen
xsiar password --length 48 --groups lower upper digits symbols
```

[All videos](README.md) · [Next guide](XSIAR-07-Enroll-and-check-passkeys.md)
