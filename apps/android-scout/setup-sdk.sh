#!/bin/sh
# One-time: downloads Google's Android SDK tools into ~/Android/Sdk. No sudo.
# You will be asked to read and accept Google's SDK licence.
set -eu
sdk=${ANDROID_HOME:-$HOME/Android/Sdk}
if [ ! -x "$sdk/cmdline-tools/latest/bin/sdkmanager" ]; then
    base=https://dl.google.com/android/repository
    xml=$(curl -fsS "$base/repository2-3.xml")
    zip=$(echo "$xml" | grep -o 'commandlinetools-linux-[0-9]*_latest.zip' | sort -t- -k3 -n | tail -1)
    sum=$(echo "$xml" | grep -B1 "<url>$zip</url>" | grep -o '[0-9a-f]\{40\}' | head -1)
    [ -n "$sum" ] || { echo "no checksum published for $zip" >&2; exit 1; }
    tmp=$(mktemp -d)
    curl -f -o "$tmp/clt.zip" "$base/$zip"
    echo "$sum  $tmp/clt.zip" | sha1sum -c -
    unzip -q "$tmp/clt.zip" -d "$tmp/x"
    mkdir -p "$sdk/cmdline-tools"
    mv "$tmp/x/cmdline-tools" "$sdk/cmdline-tools/latest"
    rm -rf "$tmp"
fi
"$sdk/cmdline-tools/latest/bin/sdkmanager" --sdk_root="$sdk" 'platforms;android-36' 'build-tools;36.0.0' platform-tools
