#!/usr/bin/env bash
set -euo pipefail
export PATH="$ANDROID_HOME/cmdline-tools/latest/bin:$ANDROID_HOME/platform-tools:$PATH"
cd "$(dirname "$0")"
image='system-images;android-35;google_apis;x86_64'
sudo chown "$USER" /dev/kvm
sdkmanager 'emulator' "$image" >/dev/null
export ANDROID_USER_HOME="$HOME/.android"
export ANDROID_AVD_HOME="$ANDROID_USER_HOME/avd"
mkdir -p "$ANDROID_AVD_HOME"
echo no | avdmanager create avd -f -n pocket -k "$image" -p "$ANDROID_AVD_HOME/pocket.avd"
test -s "$ANDROID_AVD_HOME/pocket.avd/config.ini"
printf 'avd.ini.encoding=UTF-8\npath=%s/pocket.avd\ntarget=android-35\n' "$ANDROID_AVD_HOME" > "$ANDROID_AVD_HOME/pocket.ini"
"$ANDROID_HOME/emulator/emulator" -list-avds | grep -x pocket
adb start-server
"$ANDROID_HOME/emulator/emulator" -avd pocket -no-window -no-audio -no-boot-anim -no-snapshot -gpu swiftshader_indirect -no-metrics -cores 2 -memory 2048 >"$RUNNER_TEMP/boot.log" 2>&1 &
export EMU_PID=$!
trap 'adb emu kill || true' EXIT
timeout 240 bash -c 'until adb shell getprop sys.boot_completed 2>/dev/null | grep -q 1; do kill -0 "$EMU_PID" || exit 1; sleep 2; done' || { tail -30 "$RUNNER_TEMP/boot.log"; exit 1; }
adb shell svc power stayon true
adb shell input keyevent KEYCODE_WAKEUP
adb shell wm dismiss-keyguard
adb shell input keyevent 82
adb shell wm size 1080x2400
adb shell wm density 320
adb shell settings put global window_animation_scale 0
adb shell settings put global transition_animation_scale 0
adb shell settings put global animator_duration_scale 0
adb install build/emulator.apk
app=net.xsiar.pocket
run_check() {
  adb shell am start -W "$app/.Pocket"
  python3 - <<'PY'
import re, subprocess, time, xml.etree.ElementTree as ET
def ui():
    subprocess.run(["adb","shell","uiautomator","dump","/sdcard/view.xml"],check=True,stdout=subprocess.DEVNULL)
    return ET.fromstring(subprocess.check_output(["adb","exec-out","cat","/sdcard/view.xml"]))
def find(label):
    for _ in range(12):
        time.sleep(1)
        for v in ui().iter("node"):
            if v.get("text","").startswith(label):
                return v
    raise RuntimeError(label)
def tap(label):
    l,t,r,b=map(int,re.findall(r"\d+",find(label).get("bounds")))
    subprocess.run(["adb","shell","input","tap",str((l+r)//2),str((t+b)//2)],check=True)
find("File vault")
tap("Encrypt")
tap("Encrypt and save")
find("Choose two different")
tap("Decrypt")
find("Decrypt and save")
tap("New kit")
tap("Create key kit")
find("Check the passphrase")
tap("Run offline check")
find("Offline check passed")
print("Passed mode switches, missing inputs, native keys, signed round trip and tamper rejection")
PY
}
trap 'adb logcat -d -b crash | tail -30 || true; adb logcat -d -s linker:E | tail -15 || true; adb emu kill || true' EXIT
run_check
adb shell am force-stop "$app"
run_check
adb shell settings put secure show_ime_with_hard_keyboard 1
python3 -u documents.py
