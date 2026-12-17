#!/bin/sh
# PC-side logic tests. Needs only a JDK.
set -eu
cd "$(dirname "$0")"
out=$(mktemp -d)
javac -d "$out" src/dev/rompilot/scout/Scan.java test/ScanTest.java
java -ea -cp "$out" dev.rompilot.scout.ScanTest assets/devices.tsv ../../crates/probe/tests/fixtures/android-scout.json
rm -rf "$out"
