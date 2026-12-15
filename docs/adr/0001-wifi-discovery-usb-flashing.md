# D-001: Wi-Fi for discovery only; USB for flashing

- **Status:** Amended by [`D-010`](./0010-wired-usb-and-wifi-discovery-usb-only-flashing.md) (discovery over USB or Wi-Fi; flashing over USB only)
- **Date:** 2026-12-14

## Context

Users often ask to flash custom ROMs wirelessly because Android supports Wireless ADB debugging. However, Wireless ADB is a service provided by the booted Android operating system. Bootloader unlocking and partition flashing happen in the bootloader, `fastbootd`, or recovery, where consumer Android bootloaders provide no dependable wireless flashing path (`roadmap.md` §0).

At the same time, offering a zero-write wireless read-only scan enables an immediate, low-risk MVP (`v0.1` Scout + `v0.2` Oracle) that determines whether a phone can be flashed before asking the user to connect a cable or alter device state.

## Decision

1. **Use Wi-Fi (wireless ADB) strictly for read-only discovery and probing** (`crates/probe`, `v0.1` Scout). Read-only behavior is enforced by test with zero write commands (`roadmap.md` §3).
2. **Require a USB connection for all bootloader, `fastbootd`, recovery, restore, and flashing steps** (`v0.5` Lifeline, `v0.6` First Flight).
3. Enforce preflight checks before destructive steps over USB: verify battery $\ge 60\%$, host disk space, and USB connection stability (invariant S5), keep a verified stock restore image on disk first (S4), and re-verify codename and model/SKU in both Android and fastboot (S2).

## Consequences

- **Positive:** Read-only discovery over Wi-Fi cannot brick a phone or erase user data, making the `v0.1`–`v0.2` compatibility verdict safe to run before touching a cable.
- **Positive:** All partition writes run over a direct physical link rather than depending on OS-level Wi-Fi services that vanish on reboot into the bootloader.
- **Negative / Trade-offs:** Users must still connect a USB cable to unlock, back up/restore, or flash; host OS driver issues (especially on Windows) require a preflight driver check (`mind.md` Risk register).
- **Negative / Trade-offs:** Identity verification must span both wireless/USB Android mode and USB fastboot mode (S2).

## Alternatives considered

- **Wireless-only flashing:** Rejected because consumer bootloaders, `fastbootd`, and recovery lack a reliable standard wireless flashing transport (`roadmap.md` §0).
- **USB-only from step one:** Rejected for initial discovery because wireless pairing reduces friction for the read-only compatibility scan (`v0.1`–`v0.2`).
