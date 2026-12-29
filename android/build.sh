#!/usr/bin/env bash
set -euo pipefail
umask 077
cd "$(dirname "$0")"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
bt="$ANDROID_HOME/build-tools/35.0.0"
jar="$ANDROID_HOME/platforms/android-35/android.jar"
mkdir -p "$work"/{classes,dex,res/drawable-nodpi}
cp ../src/xsiar/icon.png "$work/res/drawable-nodpi/icon.png"
"$bt/aapt2" compile --dir "$work/res" -o "$work/res.zip"
"$bt/aapt2" link -I "$jar" --manifest AndroidManifest.xml -o "$work/app.apk" "$work/res.zip"
javac --release 8 -encoding UTF-8 -classpath "$jar" -d "$work/classes" ./*.java
"$bt/d8" --min-api 29 --lib "$jar" --output "$work/dex" "$work"/classes/net/xsiar/pocket/*.class
zip -q -X -j "$work/app.apk" "$work/dex/classes.dex"
(cd build && zip -q -X "$work/app.apk" lib/{arm64-v8a,x86_64}/libpocket.so)
python3 normalize.py "$work/app.apk" "$work/fixed.apk"
"$bt/zipalign" -f -P 16 4 "$work/fixed.apk" build/aligned.bin
"$bt/aapt2" dump badging build/aligned.bin | tee "$work/report"
grep -F "package: name='net.xsiar.pocket' versionCode='1' versionName='0.8.2'" "$work/report"
grep -F "native-code: 'arm64-v8a' 'x86_64'" "$work/report"
if grep -E 'uses-permission|application-debuggable' "$work/report"; then exit 1; fi
export TEST_PASSWORD=$(openssl rand -hex 24)
keytool -genkeypair -keystore "$work/test.p12" -alias test -keyalg RSA -keysize 3072 -validity 2 -dname "CN=XSIAR emulator only" -storepass:env TEST_PASSWORD
"$bt/apksigner" sign --ks "$work/test.p12" --ks-pass env:TEST_PASSWORD --out build/emulator.apk build/aligned.bin
"$bt/apksigner" verify --verbose --print-certs build/emulator.apk
"$bt/zipalign" -c -P 16 4 build/emulator.apk
