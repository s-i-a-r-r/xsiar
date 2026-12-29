# XSIAR Pocket

**Offline file encryption for Android** · [Build and test](https://github.com/s-i-a-r-r/xsiar/actions/workflows/android.yml) · [Desktop format](../docs/FORMAT.md) · [Device worksheet](DEVICE.md)

| New kit | Encrypt | Decrypt |
| --- | --- | --- |
| Create a private `.xkit` with a long random passphrase. | Select the kit and a file up to **4 MiB**. | Select the same kit and the signed `.xs` packet. |
| Store a separate backup and keep its password elsewhere. | Save the encrypted copy in local storage. | Save as a new file and restore its original extension. |

**Keep the original until you restore and compare a copy.** Losing either the kit or the passphrase loses access. Anyone with both can also sign files as you. The kit is private. Never send it with a packet.

## What the phone does

```mermaid
flowchart TD
    A["Choose local documents"] --> B{"Can all three keys open?"}
    B -->|No| R["Stop without a save prompt"]
    B -->|Yes| C{"Operation"}
    C -->|Encrypt| D["Pad, encrypt and sign"]
    C -->|Decrypt| E{"Valid signatures and authenticated data?"}
    E -->|No| R
    E -->|Yes| F["Save restored bytes"]
    D --> G["Save encrypted packet"]
    F --> H["Read back and compare"]
    G --> H
```

### One kit, one holder

The kit contains **two hybrid recipient keys and one hybrid signing key**. Pocket generates them independently and locks each with a fresh salt and nonce. The same passphrase opens all three. This setup is for personal files. For independent holders, separate passwords, passkeys, lifecycle checks or streaming files, use [desktop or CLI](../START-HERE.md).

| Property | Pocket |
| --- | --- |
| Android | 10 or later, ARM64 or x86-64. The minimum version is a build setting. See the device worksheet for test coverage. |
| File access | Android's document picker. No network or broad storage permission. A selected provider, device keyboard or sync service can still process data. |
| Packet | Signed XSIAR v3 small message, suite 1 on encryption, padding, empty context. No streaming container, extra factor or unsigned mode. |
| Kit | 433 bytes. Two 155-byte `XS-KEY03` blobs followed by one 123-byte `XS-SIG03` blob. Standard Argon2id profile of 64 MiB, three iterations and four lanes. |
| Privacy | File contents only. Sizes, timestamps, public fingerprints, folder names and repeated use of the same kit can link activity. No replay log or protection against a compromised phone. |
| Memory | Work runs in a short-lived packaged process. Input travels over anonymous pipes. Selected buffers are cleared. System components, Java and libraries may keep copies. |

## Test evidence

[Revision 580404a](https://github.com/s-i-a-r-r/xsiar/commit/580404aeda57c128ef2bfe23047cc8d53369e6c5) · [Full run](https://github.com/s-i-a-r-r/xsiar/actions/runs/52512228434)

| Test | Result | Scope |
| --- | --- | --- |
| [Python exchange](https://github.com/s-i-a-r-r/xsiar/actions/runs/52512228434/job/162460577200) | Passed | Desktop-host worker with both kit sources, size boundaries and refusal cases |
| [APK packaging](https://github.com/s-i-a-r-r/xsiar/actions/runs/52512228434/job/162460577502) | Passed | ARM64 and x86-64, no requested permissions, v3 test signature |
| [Android 15](https://github.com/s-i-a-r-r/xsiar/actions/runs/52512228434/job/162460577502) | Passed | x86-64 emulator, two cold starts, invalid inputs, tamper rejection and document picker round trip across process death |
| Hardware | Untested | [Physical ARM64 checklist](DEVICE.md) |
| Dependency evidence | Incomplete | 54 of 62 ARM64 dependencies and 55 of 63 x86-64 dependencies still need review. The two sets overlap. |

## Try a disposable file

1. Use **Run offline check**. It generates a temporary kit, restores a small marker and rejects a modified signature.
2. Create a different kit using **New kit**. Enter a random passphrase of at least 15 characters twice. Save to a local folder.
3. Select **Encrypt**, choose the kit and a small text file, then enter the passphrase. Save the packet.
4. Close the app. Reopen it, select **Decrypt**, choose the kit and packet and enter the passphrase. Save the result to a new location. Compare it with the original.
5. Repeat with the wrong password. The app should offer no output file.

### Read a Pocket packet with Python

Use the XSIAR Python library in a private terminal. Avoid passing the password on the command line. This example uses the default filenames and refuses an existing destination.

```python
from getpass import getpass
from pathlib import Path
from xsiar import decrypt, keystore

kit = Path("private.xkit").read_bytes()
if len(kit) != 433 or Path("sealed.xs").stat().st_size > 5 * 1024**2:
    raise ValueError("Check file sizes")
pw = getpass("Kit passphrase ")
first, second, signer = [
    keystore.unlock(blob, pw)
    for blob in (kit[:155], kit[155:310], kit[310:])
]
data = decrypt(Path("sealed.xs").read_bytes(), [first, second],
               trusted_signers=[signer.public_key()])
with Path("restored.bin").open("xb") as destination:
    destination.write(data)
```

To send a file back, use `xsiar.encrypt(data, [first.public_key(), second.public_key()], signer=signer)` with at most 4 MiB and save those bytes as a new packet. The standard streaming file command uses a different container.

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| No save prompt | Check the kit, password and packet type. A bad signature, missing key or damaged packet also stops here. |
| Save incomplete | Check free space and provider access. Remove any partial plaintext copy. Reopen the original and retry locally. |
| Screen rotated during save | Restart the operation. Pocket discards in-memory results when Android destroys the activity. |
| Offline check fails | Check architecture, available memory and OS policy for packaged native executables. Reproduce with synthetic files only. |

## Build and verify

The [workflow](../.github/workflows/android.yml) uses JDK 17, Android SDK 35, build tools 35.0.0, NDK 28.2.13676358 and the repository's Rust toolchain and lockfile. Run from the repository root on Linux with `ANDROID_HOME` set. Use a disposable emulator host with KVM for the last command. The script creates an AVD called `pocket` and changes emulator settings.

```sh
python -m pip install -r requirements.lock
python tools/portable.py build public
python -m pip install --no-deps public/*.whl
python android/target_check.py
bash android/native.sh host
bash android/native.sh
bash android/build.sh
bash android/emulator.sh
```

Before signing, the build normalizes archive metadata, verifies all entry contents and compares two unsigned packages. Compare the recorded SHA-256 across separate runners to check the native build too.

The host test covers both directions, Python-generated and phone-generated kits, 0 to 4 MiB payloads, differing Unicode normalization, wrong credentials, mismatched signers, missing keys, tampering and truncation. The Android job checks the manifest, ABIs, alignment, APK signature, actual native executable and UI. Its disposable test identity has no production authority. Public release requires completed dependency reviews, a backed-up XSIAR signing identity and documented hardware results.
