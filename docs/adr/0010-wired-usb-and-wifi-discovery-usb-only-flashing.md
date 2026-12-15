# D-010: Discovery over USB or Wi-Fi; flashing over USB only

- **Status:** Accepted (amends [`0001`](./0001-wifi-discovery-usb-flashing.md))
- **Date:** 2026-12-15

## Context

[`D-001`](./0001-wifi-discovery-usb-flashing.md) originally chose Wi-Fi (Wireless ADB) for initial `v0.1` Scout discovery because wireless pairing avoids asking users to connect a cable before seeing a compatibility verdict. However, Android built-in Wireless Debugging (QR / 6-digit pairing over TLS mDNS) requires **Android 11 (API 30) or later**. Older devices—a large share of the custom-ROM audience—can only use **USB debugging (`UsbAdb`)** over a cable, and users who later continue to bootloader recovery or flashing need a USB data cable anyway.

Separately, users with Android 11+ devices plugged in over USB while also connected to Wireless ADB appear twice in `adb devices -l`, and host USB permission/wait states (`no permissions` on Linux, `authorizing`, `offline`, `recovery`, `sideload`) need dedicated first-class handling without ever switching devices into `adb tcpip` mode or silently installing OS drivers.

## Decision

1. **Discovery over USB or Wi-Fi (`v0.1` Scout):** Users may connect their phone for read-only discovery and compatibility scanning via **USB cable (`UsbAdb`)** or **Wi-Fi (`WirelessAdb`)**. Both paths execute the exact same allowlisted read-only `getprop` / `dumpsys battery` queries enforced by `ProcessTransport::scout_readonly()`.
2. **Flashing strictly over USB (`D-001` preserved):** All bootloader, `fastbootd`, recovery/sideload, restore, and partition-writing stages (`v0.5+`) remain **USB-only**. No device is ever switched into `adb tcpip` mode.
3. **Deduplication & explicit targeting (`-s`):**
   - Live ADB probe and scan commands always target a single attached endpoint via `-s <target>`.
   - `TransportMode` (`UsbAdb` vs `WirelessAdb`) discovered from `adb devices -l` is passed through to scanning instead of re-guessing from target strings.
   - When the same hardware serial is simultaneously reachable via both USB and Wi-Fi, discovery deduplicates by serial strictly in memory (never displaying or logging raw serials) and **prefers the USB entry**.
4. **First-class host/device wait states:** `parse_adb_devices` distinguishes `NoPermissions` (Linux udev/plugdev instructions) and `Authorizing` (waiting for on-device confirmation), surfaces non-booted states (`Recovery`, `Sideload`, `Bootloader`) without scanning them as booted Android, and clears/refuses partial scans cleanly on mid-scan USB disconnect.
5. **Polling & session hygiene:** While the desktop Connect view is open, discovery polls `adb devices -l` every 2 seconds (no manual Discover button). Silent driver installers are forbidden, and the UI reminds the user to turn off USB debugging once their session ends.

## Consequences

- **Positive:** Phones older than Android 11 are supported cleanly in `v0.1` Scout without custom workarounds or `adb tcpip`, and one cable carries users from discovery straight through physical USB stages.
- **Positive:** Dual-connected phones no longer confuse users with duplicate USB + Wi-Fi rows.
- **Negative / Trade-offs:** Linux users without distro udev rules may hit `no permissions` and must apply `plugdev`/udev steps manually; Windows users on vendor-specific OEMs must still install OEM USB drivers themselves (shown as guidance, never installed silently).
