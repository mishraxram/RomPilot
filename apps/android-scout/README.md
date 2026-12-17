# CanIFlash (RomPilot Android Scout)

Install it on the phone and it scans that phone: identity, bootloader lock (hardware key attestation), battery,
Treble and A/B, then says what the custom ROM situation is. Zero permissions, offline, read-only.
It does not flash; flashing still needs a PC over USB.

    ./test.sh        # logic tests, JDK only
    ./setup-sdk.sh   # once
    ./build.sh       # build/caniflash.apk

Install: `adb install -r build/caniflash.apk` (USB debugging on).

## Limits

- Device data is the LineageOS wiki list, not a signed RomPilot recipe, so the app never answers "Supported".
- The attestation certificate chain is not verified; a rooted phone can fake the lock state.
- Some phones hide `ro.boot.*` from apps. Unreadable values are shown as unknown.
- Brand unlock rules (Samsung, Huawei, vivo, ASUS, Xiaomi) are public reports and can change.

## Data

`assets/devices.tsv` is derived from the [LineageOS wiki](https://github.com/LineageOS/lineage_wiki).
Columns: page, name, codename, models, maintained, latest version.
The wiki content is licensed [CC BY-SA 3.0](https://creativecommons.org/licenses/by-sa/3.0/), and so is this file;
the app code is GPL-3.0-only like the rest of RomPilot.

## Report

"Copy report" and "Share redacted report" give the on-screen text plus a JSON block in the desktop Scout's
`rompilot.scout.v1` schema (no serial number or other identifier). Sharing only happens when you pick a target.
A short Hindi summary can be toggled on; the details stay in English.
