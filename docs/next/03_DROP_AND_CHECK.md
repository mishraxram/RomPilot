# Step 3: drop and check

The user drags ROM files into the app. RomPilot says whether they fit this phone, why, and what it could **not** confirm. This works without flashing and is the product's wedge.

A file check can show that a file **says** it is for your phone and matches a published hash. It cannot prove an unknown ROM is free of malware.

## Trust levels
| Level | Meaning | May flash? |
|---|---|---|
| L3 Verified | Matches the signed registry, or a project signature checked against a pinned key | Guided |
| L2 Source-matched | Matches the hash the official source publishes over HTTPS | Guided, with source shown |
| L1 Fits, unknown origin | Device metadata matches; nothing vouches for the file | Expert lane only |
| L0 Refused | Wrong device, unreadable, ambiguous or dangerous | Never, no override |

**This changes invariant S3.** Before coding, add an ADR and reword S3: guided installs need L2 or L3; L1 is allowed only in the expert lane below.

**Expert lane:** bootloader already unlocked by the user; verified stock restore image on disk; a plain warning that the ROM can read everything on the phone; typed confirmation; no bootloader, modem, EFS, persist or partition-table writes; never automatic.

## What to inspect
| Input | Read | Rule |
|---|---|---|
| OTA zip | `META-INF/com/android/metadata` (`pre-device`, `post-build`, patch level, timestamp), `payload_properties.txt`, whole-file signature | `pre-device` must include the codename |
| Fastboot zip | `android-info.txt` (`require board=`, bootloader, baseband) | Every requirement must match the phone |
| Legacy zip | device asserts in `updater-script`, parsed, **never executed** | Cannot parse means L0 |
| Bare `.img` | header and AVB data | No identity of its own: needs an L2/L3 hash, else L0 |
| Add-ons (GApps, recovery) | architecture, Android version, codename | The whole set must be coherent |

Vendor packages may include `flash_all` scripts, some of which **relock** the bootloader. Never run a bundled script.

## Design
- New `crates/inspect`: pure parsing, size and entry limits, no path traversal or symlinks, fuzz tests.
- Hash and inspect a private staged copy, and flash those same bytes.
- Result screen: one verdict, then rows for device, firmware, rollback, origin, and "not checked".

## Acceptance criteria
- Corpus of at least 20 real and hostile files: zero wrong-device files pass.
- Zip bomb, traversal, truncated and edited-metadata cases are refused.
- An edited ROM with correct metadata shows L1, never L2 or L3.
