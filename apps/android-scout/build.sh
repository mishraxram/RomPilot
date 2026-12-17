#!/bin/sh
# Builds a debug-signed APK with the SDK tools only (no Gradle). Run setup-sdk.sh once first.
set -eu
cd "$(dirname "$0")"
sdk=${ANDROID_HOME:-$HOME/Android/Sdk}
bt=$sdk/build-tools/36.0.0
jar=$sdk/platforms/android-36/android.jar
rm -rf build
mkdir -p build/classes build/dex
javac --release 17 -classpath "$jar" -d build/classes src/dev/rompilot/scout/*.java
"$bt/d8" --min-api 24 --lib "$jar" --output build/dex build/classes/dev/rompilot/scout/*.class
"$bt/aapt2" link -I "$jar" --manifest AndroidManifest.xml -A assets -o build/unsigned.apk
(cd build/dex && zip -q ../unsigned.apk classes.dex)
"$bt/zipalign" -f 4 build/unsigned.apk build/aligned.apk
key=$HOME/.android/debug.keystore
if [ ! -f "$key" ]; then
    mkdir -p "$HOME/.android"
    keytool -genkeypair -keystore "$key" -storepass android -keypass android -alias androiddebugkey \
        -keyalg RSA -validity 10000 -dname "CN=Android Debug"
fi
"$bt/apksigner" sign --ks "$key" --ks-pass pass:android --out build/rompilot-scout.apk build/aligned.apk
"$bt/apksigner" verify build/rompilot-scout.apk
echo "APK: $(pwd)/build/rompilot-scout.apk"
