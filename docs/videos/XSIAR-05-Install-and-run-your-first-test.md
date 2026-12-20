# 05 · Install and run your first test

[Watch 00:37](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-05-Install-and-run-your-first-test.mp4) · [Subtitles](XSIAR-05-Install-and-run-your-first-test.srt) · [Reference](../../START-HERE.md) · [All guides](README.md)

The installation commands assume a new virtual environment. If PowerShell blocks activation, use the [direct executable paths](../../START-HERE.md#python-edition).

### 00:00 · Windows PowerShell

On Windows, create and activate a fresh environment with Python 3.11 or later.

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
```

### 00:06 · macOS or Linux

On macOS or Linux, use these commands instead. Keep any 0.7 installation separate.

```sh
python3 -m venv .venv
source .venv/bin/activate
```

### 00:12 · Install the desktop

Install the GUI, terminal and library together. For the terminal alone, omit [gui].

```sh
python -m pip install --upgrade "xsiar[gui]==0.8.1"
```

### 00:18 · Check the installation

Check the version and platform. The memory test clears a disposable buffer. Other copies may remain.

```sh
xsiar --version
xsiar system
xsiar memory-check
```

### 00:25 · Start the app

Run the demo with temporary keys. After the self-test passes, launch the desktop.

```sh
xsiar demo
xsiar gui
```

### 00:31 · Test both ciphers

Click Run self-test to repeat the check in the app. Then follow guide 01 to set up your keys.

[All videos](README.md) · [Next guide](XSIAR-06-Generate-a-private-passphrase.md)
