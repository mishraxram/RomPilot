# Step 2A: wired (USB) debugging

Do this after `01_STABILIZE.md` and before the 10-phone scan.

## Why
- Built-in wireless debugging needs Android 11 or later. Older phones, a large part of the custom ROM audience, need a cable.
- Flashing needs the cable anyway, so one cable can carry the user from scan to install.

Add an ADR amending 0001: **discovery over USB or Wi-Fi; flashing over USB only.**

## What already exists (`cc0d657`, from code reading)
`parse_adb_devices` marks non-network targets as `UsbAdb`, and the UI can select and scan them. Extend this; do not rebuild it. It has not been verified on a physical phone.

| Gap | Fix |
|---|---|
| Linux `no permissions` parses as `Unknown("no")` | Add a `NoPermissions` state with its fix |
| `authorizing` is unhandled | Treat as waiting |
| Screen copy speaks only of wireless | Connect screen offers **USB cable** or **Wi-Fi** |
| One phone on USB and Wi-Fi appears twice | Merge by serial (never display it); prefer USB |
| Nothing detected gives little help | Checklist below |
| `detect_adb_transport_mode` re-guesses the type | Pass it through from discovery |

## User flow
1. Enable Developer options, then **USB debugging**.
2. Plug in with a data cable.
3. Tap **Allow** on the phone.

The app polls `adb devices -l` every 2 seconds while the connect screen is open. No Discover button.

| State | Tell the user |
|---|---|
| Nothing | Try a data cable and another port; on Windows, install the phone maker's USB driver |
| `unauthorized` | Unlock the phone and tap Allow |
| `no permissions` | Show the Linux fix |
| `offline` | Replug, or toggle USB debugging |
| `device` | Ready to scan |
| `recovery`, `sideload` | Show the mode; do not scan it as Android |

Linux fix (Kali / Debian):
```bash
sudo apt install -y android-sdk-platform-tools-common
sudo usermod -aG plugdev "$USER"   # log out and back in
adb kill-server && adb devices
```

## Rules
- Always target one device with `-s`.
- Never switch a phone into `adb tcpip` mode.
- USB scans use the same read-only allow-list.
- Never install drivers silently.
- When the session ends, remind the user to turn USB debugging off.

## Acceptance criteria
- Parser fixtures for every state, including a real `no permissions` line.
- Unplugging mid-scan shows a clear error and no partial verdict.
- The no-write test covers the USB path.
- You verify on real phones: one older than Android 11 over USB, and one newer over USB and Wi-Fi showing a single entry.
- Verified on Linux and Windows.
