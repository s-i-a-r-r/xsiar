# XSIAR 0.7.0

Extract the [desktop ZIP](https://github.com/s-i-a-r-r/xsiar/releases/download/v0.7.0/XSIAR-0.7.0.zip) and open the matching program in the XSIAR folder. On Linux or macOS, start it in a terminal if your file manager does not launch executables. For example, run `./XSIAR-Linux-x64` from this directory.

| System | Launcher | Requirements |
| --- | --- | --- |
| Windows, most Intel or AMD PCs | XSIAR-Windows-x64.exe | 64-bit Windows |
| Windows on ARM | XSIAR-Windows-arm64.exe | Native ARM64 |
| Linux on Intel or AMD | XSIAR-Linux-x64 | glibc 2.34+, a desktop session and Qt system libraries |
| Linux on ARM | XSIAR-Linux-arm64 | glibc 2.39+, a desktop session and Qt system libraries |
| Mac with Apple silicon | XSIAR-macOS-arm64 | macOS 14+ |
| Intel Mac | XSIAR-macOS-x64 | macOS 14+, Xcode command line tools, Rust, pkg-config and OpenSSL development files |

The applications are unsigned. See the [test record](https://github.com/s-i-a-r-r/xsiar/blob/v0.7.0/docs/VALIDATION.md). The Intel Mac launcher has to compile cryptography and bcrypt locally because their pinned versions have no Intel Mac wheels. Follow your operating system’s security policy. Do not disable protection to run an untrusted binary.

## First launch

The launcher contains XSIAR. It downloads a checksum-pinned copy of uv from PyPI and uses it to install CPython 3.12.16 and the listed Python dependencies. This needs internet access to GitHub, its release asset hosts and PyPI. Allow setup to finish. No administrator rights or global Python installation are required for the binary-wheel targets. The app does not upload your files. Subsequent launches reuse the installed environment. Updates require a new build.

Use a private account directory. Linux and macOS store the runtime under `~/.xsiar-desktop`. Windows uses `%LOCALAPPDATA%\.xsiar-desktop`. Keep your files and keys outside that directory. If installation was interrupted, first close all launcher processes, then rename only the affected version directory and relaunch. Never delete a directory containing personal keys or data.

## Protect and recover your first file

Start with a disposable sample. XSIAR uses a simulated phase and carrier model, post-quantum ML-KEM-1024 for keys and ChaCha20-Poly1305 for the file.

1. Choose **Files** for a document or **Migration** for an existing key export. Keep the first XCQE option. Drop your file onto Input file or click Browse, then review the suggested output name.
2. Click **Create recovery set**. Choose a private folder and a name such as `team`. For each holder select **Passphrase**, **Device passkey** or **Passphrase + device passkey**. To use one policy for everyone, set A and click **Apply A to all**. Click **Create three pairs**. Complete each prompt in order. For passkeys, match the holder and set code in the local browser. Click **Use these three keys** to fill A, B and C automatically.
3. Click **Encrypt and split** and then **Verify two parts**. Check the paths and click **Verify two parts** again. Unlock each selected private key with its own factors. For a new set, switch between A+B, B+C and A+C to check every holder. Look for confirmation that the contents match the original.
4. Try **Recovery → Recover a file** to a fresh filename. Any two different numbered parts and any two distinct private keys from the same set work. For example, parts 1 and 3 work with keys A and B.
5. Keep each private `.key` with its own holder and store the parts separately. The quick setup initially creates all six key files together. For independent custody, each holder can use **Keys → Single recovery pair** on their own device and share only their verified public `.pub`.

Passkey enrollment requires a browser and a provider with WebAuthn PRF support. Only approve your own request on localhost. Keep private key files as well as their unlock factors. A cancelled setup can leave unused passkeys at the provider. See the [holder guide](https://github.com/s-i-a-r-r/xsiar/blob/v0.7.0/docs/PASSKEYS.md).

## Choose a different option

- For one encrypted file, use **Files → Armour → One encrypted file**. Leave Public key empty for a passphrase or choose the recipient’s verified `.xhpub`. A signing `.xspub` only verifies signatures. Select **Encrypt file**, **Set up verification**, then **Verify file**. Use the matching private `.xhkey` for recipient files. Keep any context text for restoration.
- For a new password, open **Passphrases** first. Choose 8–64 words and a separator or 15–1,024 characters and character groups. Store it privately before leaving the screen.
- For SSH, RSA, PGP, tokens or other exports, use **Migration**. Your existing file is the input. XSIAR preserves the bytes, including inner encryption. Keep the old reader and password. Replace live tokens or non-exportable hardware credentials through their provider.

XSIAR streams split files above 16 MiB in 4 MiB blocks. Armour streams 1 MiB chunks. Both file formats encode lengths up to 2⁶⁴ − 1 bytes. Free space, OS and filesystem limits apply. Messages, XSB conversion and the in-memory split API retain a 16 MiB plaintext limit.

Keep a separate backup. Lost credentials can make recovery impossible. Independent cryptographic review is pending.

## Terminal and Python

Pass `demo`, `--help` or an XSIAR command to the launcher. For a separate Python installation, use Python 3.11 through 3.15 in an activated virtual environment.

```sh
python -m pip install "xsiar[gui,ssh,capture]==0.7.0"
python -m xsiar demo
python -m xsiar gui
```

[More examples](https://github.com/s-i-a-r-r/xsiar/blob/v0.7.0/docs/COOKBOOK.md) · [Security](https://github.com/s-i-a-r-r/xsiar/blob/v0.7.0/SECURITY.md)
