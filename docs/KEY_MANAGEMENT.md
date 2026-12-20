# Key management

All recipient keys are required. Losing one means losing access forever. Preserve each individual key in a different secure location under its owner's control. Each extra copy increases exposure. Keep file passwords separate and test the entire process on disposable data before trusting it.

A signer has a secret .xsign and a public .xverify. Independently authenticate the latter. A recipient has a private-use .xsk and a signed public .xpk. Share only the public bundle. An owner certifies it using a signing pair. The CLI looks for owner.xsign unless you specify --sign. A separate owner supplies a trusted .xverify with --owner on seal. Check fingerprints via a different trusted channel.

The private-use file embeds the signed public bundle. Software identities store only an encrypted seed after that bundle. Passkey identities store only a public descriptor. Protect that metadata too. On POSIX use mode 0600 for private files and password files. On Windows use a private directory with appropriate ACLs. Never upload private keys or passphrase files for help.

## Three keys in one session

Create a signer once with `xsiar sign-keygen owner`. Protect its .xsign file and exchange the .xverify file independently. The signer cannot open files on its own.

Run `xsiar enroll-group team` to create three browser passkeys in turn. Use a fresh directory name. The authentication prompts come from your browser or operating system. To choose different settings for each holder, supply one --member per key. These commands create three keys, seal a disposable file, then open it.

```sh
xsiar enroll-group team --member browser-bound@30d --member software@90d --member fido2@365d
xsiar seal example.txt example.xs3 --to team/holder-01 --to team/holder-02 --to team/holder-03
xsiar unseal example.xs3 copy.txt --trust owner --key team/holder-01 --key team/holder-02 --key team/holder-03 --key-method browser-bound --key-method software --key-method fido2
```

The first key must be a device-bound browser credential. The second uses a separate local password. The third requires a compatible USB authenticator. Install the fido2 extra before choosing that method. Use nfc with the nfc extra and a supported reader. Browser, fido2 and nfc methods also accept the -bound suffix. No suffix allows compatible synced credentials. Expiration defaults to never. Other choices include 1h, 1d, 7d, 30d, 90d, 180d, 365d, 730d and a future UTC time such as 2030-01-01T00:00:00Z.

Give the same suite to enrollment and seal. The default is ChaCha20-Poly1305. If you select AES, use `--suite aes256` on both commands. Repeat --key-method in the order of the --key arguments for mixed groups. With three default browser credentials you can omit the method flags. Key order may change as long as all keys are supplied.

A .xpk is the signed public bundle for sealing. A .xsk is needed for opening. Passkey .xsk files hold public credential metadata. Software .xsk files hold encrypted secret material. Move each pair to its intended owner securely and separate the private-use files before relying on the group. Creating three credentials on the same device or cloud account does not establish independent custody. If enrollment stops, leave the incomplete directory unused. Some credentials may already exist on their authenticators. Verify every key on a disposable file before protecting real data.

## Desktop choices

The desktop starts with three software keys. Select 2 through 32 holders and choose each method and expiry independently. For three passkeys choose the browser or USB method on all three rows. A provider can require multiple touches. No provider is replaced automatically on failure. The command-line enrollment default remains three browser passkeys.

## Generate a passphrase locally

In **Passphrases**, choose words and a separator or characters and the desired character groups. Changing a setting clears the displayed result. In a private terminal use `xsiar password --words 16` or `xsiar password --length 48`. The generator permits 8 to 64 independent draws from 290 words with hyphen, space, dot or underscore separators. Prefer at least 16 words. Character mode accepts 15 to 1024 characters. Select groups using `--groups lower upper digits symbols`. Numeric-only generation is refused. Shorter outputs and smaller alphabets reduce the number of possibilities.

The command displays the result on an interactive terminal only. It refuses redirected output. Screen recording, scrollback and anyone looking at the screen can capture it. XSIAR does not retain the result. Use a different password for each key and keep it safe.
