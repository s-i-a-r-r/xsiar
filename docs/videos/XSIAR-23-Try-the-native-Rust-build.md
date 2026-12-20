# 23 · Try the native Rust build

[Watch 00:43](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-23-Try-the-native-Rust-build.mp4) · [Subtitles](XSIAR-23-Try-the-native-Rust-build.srt) · [Reference](../../START-HERE.md) · [All guides](README.md)

These instructions use the evaluation source build. For existing downloads, check [signed build provenance](../RELEASE.md#signed-build-provenance) and the [outstanding reviews](../STATUS.md#limits-and-outstanding-work). The Rust utility only inspects or verifies packets.

### 00:00 · Prepare a separate environment

On macOS or Linux, use a fresh environment in the 0.8.1 source tree. Install Rustup and build tools first.

```sh
python -m venv native
source native/bin/activate
```

### 00:07 · Build the application

The source build includes the Rust core. Native builds are for evaluation. Review the outstanding checks before use.

```sh
python -m pip install ".[gui,fido2,ssh]"
```

### 00:15 · Identify the backend

Check which implementation loaded. This identifies the backend only. Verify downloaded build provenance separately.

```sh
python -c "import xsiar.api as api; print('Rust' if hasattr(api, '_native') else 'Python')"
```

### 00:23 · Test the application

Run the self-test before opening the desktop. Use disposable keys while evaluating this build.

```sh
xsiar demo
xsiar gui
```

### 00:29 · Inspect without private keys

From the repository root, point the Rust utility at a sample packet. The recipient count alone is unverified.

```sh
cargo run --locked -p xsiar-cli -- inspect note.xs3
```

### 00:36 · Check a signed packet

Use the trusted verification file. For a bound packet, add --context-file with the exact original bytes.

```sh
cargo run --locked -p xsiar-cli -- verify note.xs3 --trust owner.xverify
```

[All videos](README.md)
