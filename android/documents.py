"""Exercise Android's local picker using a disposable kit and synthetic data only."""
import re
import subprocess
import time
import xml.etree.ElementTree as ET


def adb(*args):
    return subprocess.check_output(["adb", *args], timeout=20)


def shell(*args):
    return adb("shell", *args)


def ui():
    shell("uiautomator", "dump", "/sdcard/view.xml")
    return list(ET.fromstring(adb("exec-out", "cat", "/sdcard/view.xml")).iter("node"))


def find(label):
    for _ in range(6):
        time.sleep(0.4)
        nodes = ui()
        for node in nodes:
            if node.get("text", "").lower().startswith(label.lower()):
                return node
    raise RuntimeError((label, [node.get("resource-id") for node in nodes if node.get("resource-id")]))


def tap(node):
    l, t, r, b = map(int, re.findall(r"\d+", node.get("bounds")))
    shell("input", "tap", str((l+r)//2), str((t+b)//2))


def press(label):
    tap(find(label))


def password(confirm=False):
    fields = [node for node in ui() if node.get("class") == "android.widget.EditText"]
    assert len(fields) == (2 if confirm else 1)
    for field in fields:
        tap(field)
        time.sleep(0.8)
        shell("input", "text", "DisposableLocalKit47293")
        shell("input", "keyevent", "BACK")
        time.sleep(0.8)


def save():
    time.sleep(2)
    press("Save")
    find("Saved and verified")


def choose(label, filename):
    press(label)
    time.sleep(1)
    nodes = ui()
    if not any(node.get("text") == filename for node in nodes):
        menu = next(n for n in nodes if n.get("content-desc") in {"Show roots","Show locations","Navigate up"})
        tap(menu)
        press("Downloads")
    press(filename)
    time.sleep(1)


shell("echo", "XSIAR_Pocket_marker", ">", "/sdcard/Download/original.bin")
shell("am", "broadcast", "-a", "android.intent.action.MEDIA_SCANNER_SCAN_FILE",
      "-d", "file:///sdcard/Download/original.bin")
press("New kit")
password(True)
press("Create key kit")
save()
assert len(adb("exec-out", "cat", "/sdcard/Download/private.xkit")) == 433
print("Created and verified an encrypted kit")
press("Encrypt")
choose("1    Choose", "private.xkit")
choose("2    Choose", "original.bin")
password()
press("Encrypt and save")
save()
packet = adb("exec-out", "cat", "/sdcard/Download/sealed.xs")
assert packet.startswith(b"XSIAR03!") and b"XSIAR_Pocket_marker" not in packet
print("Encrypted a local document")
shell("am", "force-stop", "net.xsiar.pocket")
shell("am", "start", "-W", "net.xsiar.pocket/.Pocket")
press("Decrypt")
choose("1    Choose", "private.xkit")
choose("2    Choose", "sealed.xs")
password()
press("Decrypt and save")
save()
assert adb("exec-out", "cat", "/sdcard/Download/restored.bin") == b"XSIAR_Pocket_marker\n"
print("Restored original bytes after a cold start")
