<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/banner-dark.svg">
  <img src="assets/banner-dark.svg" width="100%" alt="RomPilot: know what your phone can safely run, before you flash it">
</picture>

![Status: pre-alpha](https://img.shields.io/badge/status-pre--alpha-8E2F3C?style=flat-square&labelColor=100E14)
![Planned platforms](https://img.shields.io/badge/planned-Windows%20%7C%20Linux%20%7C%20macOS-C49B52?style=flat-square&labelColor=100E14)
![Planned stack](https://img.shields.io/badge/stack-Tauri%202%20%2B%20Rust-4A8C7B?style=flat-square&labelColor=100E14)
[![PRs welcome](https://img.shields.io/badge/PRs-welcome-4A8C7B?style=flat-square&labelColor=100E14)](CONTRIBUTING.md)

[![Stars](https://img.shields.io/github/stars/virtual-atharvv/RomPilot?style=flat-square&labelColor=100E14&color=C49B52)](https://github.com/virtual-atharvv/RomPilot/stargazers)
[![Issues](https://img.shields.io/github/issues/virtual-atharvv/RomPilot?style=flat-square&labelColor=100E14&color=8E2F3C)](https://github.com/virtual-atharvv/RomPilot/issues)
[![Pull requests](https://img.shields.io/github/issues-pr/virtual-atharvv/RomPilot?style=flat-square&labelColor=100E14&color=4A8C7B)](https://github.com/virtual-atharvv/RomPilot/pulls)
[![Last commit](https://img.shields.io/github/last-commit/virtual-atharvv/RomPilot?style=flat-square&labelColor=100E14&color=C49B52)](https://github.com/virtual-atharvv/RomPilot/commits)
[![Release](https://img.shields.io/github/v/release/virtual-atharvv/RomPilot?include_prereleases&style=flat-square&labelColor=100E14&color=4A8C7B)](https://github.com/virtual-atharvv/RomPilot/releases)

<!-- Enable after v0.0. Until then the workflow passes without building anything.
[![Build](https://github.com/virtual-atharvv/RomPilot/actions/workflows/build.yml/badge.svg)](https://github.com/virtual-atharvv/RomPilot/actions/workflows/build.yml)
-->

[How it works](#how-it-will-work) | [Will my phone work?](#will-my-phone-work) | [Safety](#safety-promises) | [Roadmap](#roadmap) | [Contribute](CONTRIBUTING.md)

</div>

> [!IMPORTANT]
> **RomPilot is an early `v0.0.1` pre-alpha tool. There is no production release yet.** What works today is strictly **read-only / offline verification**: first-run Google Android SDK `platform-tools` (`r37.0.3`) provisioning over HTTPS after explicit license acceptance (`SHA-256` verified); wired **USB cable** (`UsbAdb`) and **Wi-Fi** (`WirelessAdb` QR / 6-digit pairing) discovery with 2-second polling, USB-preferred deduplication, and redacted/shareable `Scout` diagnostic reports (`1/10` real devices scanned: `SM-T225`/`gta7lite` on Linux; `9/10` more devices, `< Android 11` & dual USB+Wi-Fi hardware tests, and clean Windows check open); read-only USB `fastboot` probes; **Drop & Check** local inspection (`crates/inspect`, [D-011](docs/adr/0011-drop-and-check-trust-levels-and-expert-lane.md)) across OTA, fastboot, legacy `updater-script`, bare `.img`, and add-on files with honest `L3`/`L2`/`L1`/`L0` trust tiers and local `SHA-256` checks; **Official ROM Sources** (`crates/sources`) for LineageOS, crDroid, `/e/OS`, GrapheneOS/CalyxOS links, resumable allowlisted HTTPS downloads, and fail-closed Telegram Path B `rompilot.json` manifests rendered with a `"Signed by <publisher> — NOT vouched safe"` badge (no scraping); and the desktop-isolated offline Ed25519 signing/verification CLI ([`crates/signer`](crates/signer/Cargo.toml), never compiled into release desktop binaries). **Bootloader unlocking, device backup/restore, and ROM flashing on real phones are NOT implemented yet** (they exist only as in-memory `crates/sim` developer simulators, compiled out of release builds). Production keys await the owner's offline key ceremony, and all real-device flashing work stays frozen until Step 2 (`10` physical phones) passes.

## What is RomPilot?

Installing a custom ROM usually means matching device codenames by hand, reading old forum threads and hoping the downloaded file is the right one. RomPilot is a desktop app being built to replace that guesswork:

1. **Scan** your phone over USB cable or wireless debugging, without changing anything on it.
2. **Drop & check or browse sources** to verify whether an official or local ROM file fits your exact device (`L3`/`L2`/`L1`/`L0`), and what was not checked.
3. **Explain** what it can run, what it cannot, and why.
4. **Install** (planned) a verified ROM over USB, asking you only for the taps your phone maker requires.

### What makes it different

| Principle | In practice |
|---|---|
| **Evidence with every verdict** | Each answer shows the device facts and sources behind it |
| **Refuses when unsure** | An unknown model or unreadable response stops the process |
| **Builds the undo first** | Restoring stock firmware ships before installing a custom ROM |
| **Resumable installs** | Every destructive step is journaled, so an interruption can be recovered |

## How it will work

```mermaid
flowchart TD
  subgraph scout ["USB cable or Wi-Fi, strictly read-only"]
    A[Connect via USB or Wi-Fi] --> B[Scan the phone]
  end
  B --> C{Verdict & Drop Check}
  C -->|Blocked or L0 Refused| X[Explain why and stop]
  C -->|Supported / L2 / L3| D[Browse sources or verify local ROM]
  D --> E[Download & SHA-256 verify]
  E --> F[Back up media/files - planned]
  subgraph usb [Over USB cable]
    G[Preflight checks] --> H[Unlock, confirmed on the phone]
    H --> I[Flash with journal]
    I --> J{Boots?}
    J -->|No| K[Recover to stock]
  end
  F --> G
  J -->|Yes| L[Done]
```

| Step | Connection | What you do |
|---|---|---|
| Pair and scan | USB cable or Wi-Fi | Enable USB debugging (`< Android 11` or any phone) or wireless debugging (QR / pairing code) |
| Browse & Drop & Check | Offline / HTTPS | Search official sources (LineageOS, crDroid, `/e/OS`, Pixel links) or drop local `.zip`/`.img` files to check trust & compatibility |
| Verdict | None | Read the evidence and see supported vs blocked vs unverified status |
| Download and verify | HTTPS allowlist | Resumable `.part` download with exact byte-size and `SHA-256` verification |
| Back up | Planned (`v0.3`) | Choose media/shared files to keep (app data is not fully backed up) |
| Unlock and install | **USB** (planned) | Enable OEM unlocking, confirm on the phone, consent to data erasure |

## The five verdicts

| Verdict | Meaning | Next step |
|---|---|---|
| `Supported` | A maintained, verified ROM exists and the phone is ready | Choose and install |
| `NeedsPrerequisite` | Possible after an action, such as a firmware update or vendor approval | Follow the guided steps |
| `UnlockBlocked` | The maker or carrier does not allow unlocking | Stop, with the reason |
| `NoVerifiedRom` | Unlockable, but no ROM meets the registry's bar | Stop; request device support |
| `UnknownDevice` | RomPilot cannot identify the phone with certainty | Stop; nothing is written |

## Will my phone work?

Unlockability is decided by the phone maker, model, region and carrier, and **every official unlock erases the phone**. Summary as of November 2026, from [Droid-Developers' brand survey](https://droid-developers.com/bootloader-unlock-brands-2026/):

| Brand | Official unlock | Watch out for |
|---|---|---|
| Google Pixel | Yes | Carrier-locked units |
| OnePlus (global) | Yes | T-Mobile and China variants; anti-rollback on some models |
| Nothing, Fairphone | Yes | Older Fairphone software needs a code |
| Motorola, Sony Xperia | Many models | Unlock code required; carrier or regional exclusions |
| Xiaomi, Redmi, POCO | Restricted | Approval required |
| OPPO, realme | Limited | Selected models and regions only |
| Samsung (One UI 8 and later) | No | Option removed, according to press reports |
| Huawei, Honor, ASUS, vivo, iQOO | No | No public unlock programme |

An unlockable phone still needs a maintained ROM. This table describes the market, **not** RomPilot's supported devices: there are none yet.

## Safety promises

These are design rules, to be enforced by tests and review as the code arrives. They lower risk; they cannot remove it.

- Guided installs accept **L3** (signed registry / pinned key) or **L2** (official HTTPS source SHA-256); **L1** (`Fits, unknown origin`) is blocked in guided flows and restricted to an explicit Expert lane; **L0** is always refused ([`D-011`](docs/adr/0011-drop-and-check-trust-levels-and-expert-lane.md)).
- Files are staged into a private read-only directory and hashed cleanly before inspection or flashing.
- A verified stock restore image is on disk before the first destructive step.
- The bootloader is never relocked automatically.
- No bypassing of FRP, screen locks or carrier locks, and no unlock exploits.
- Registry data can select typed actions, never supply shell commands.
- Data is erased only after one explicit, plain-language consent.

The full set (S1 to S12) is in [`roadmap.md`](roadmap.md#2-safety-invariants-never-negotiable).

## Roadmap

**Current focus (Hardware Verification & Owner Gates Before Flashing):** Core software for stabilization (`docs/next/01_STABILIZE.md`), wired USB debugging (`02A_WIRED_DEBUGGING.md`), local ROM inspection (`03_DROP_AND_CHECK.md`), and official HTTPS ROM sources + Telegram Path B verification (`04_ROM_SOURCES.md`) is merged in `dev`, with `1/10` real devices read-only scanned (`SM-T225`/`gta7lite` on Linux). Real-device flashing work (`05_REAL_FLASH.md`) and new roadmap versions remain frozen until owner offline keys (`Task 3`), clean Windows verification (`Task 4`), `Protect main` ruleset (`Task 6`), `< Android 11` / dual USB+Wi-Fi hardware checks, and the `10`-phone + reference-phone hardware gates pass. **First useful release:** read-only USB/Wi-Fi Scout, `platform-tools` setup, and offline Drop & Check / ROM source verification that cannot brick anything.

| Version / Step | Name | Delivers | Actual Verified State (`0` Real Phones Flashed) |
|---|---|---|---|
| v0.0 | Bedrock | Workspace, CI, simulator | Merged (`PR #1`); `Protect main` ruleset `required_status_checks` still pending owner setup |
| v0.1 + Step 2A/2 | Scout & Wired USB | Licensed `platform-tools`, USB cable (`UsbAdb`) & Wi-Fi ADB discovery, fastboot read-only probe, shareable redacted report | Software + simulator verified; `1/10` physical read-only scan complete (`SM-T225`/`gta7lite`, Linux); `9/10` devices, `< Android 11` USB, dual USB+Wi-Fi, reference phone, & Windows check open |
| Step 3 + Step 4 | Drop & Check + ROM Sources | `crates/inspect` (`L3`/`L2`/`L1`/`L0`, `D-011`), private `0700` staging, LineageOS/crDroid/`/e/OS`/Pixel links, resumable allowlisted downloads, Telegram Path B `rompilot.json` verifier (`Signed by <publisher> — NOT vouched safe`), & isolated offline CLI [`crates/signer`](crates/signer/Cargo.toml) | Pure parser + corpus/fuzz + live LineageOS API v2 check + bilingual UI + isolated signer CLI merged (`PR #30`–`PR #34`); consenting Path B maintainer key onboarding open |
| v0.2 | Oracle | Audited Ed25519 pinned-key verification & verdict engine | Software + golden fixtures ready (`ed25519-dalek` strict mode); **owner offline public keys & signed recipes pending** |
| v0.3–v1.0 | Vault, Rehearsal, Lifeline, First Flight, Fleet, Armor, Beta, GA | Planning journals, recovery & install workflows, updater, bilingual UI | **Simulator & local crypto/file checks only (`crates/sim` compiled out of release builds); real-device execution NOT implemented yet** |

Exit gates for every version are in [`roadmap.md`](roadmap.md).

## Architecture

```text
apps/desktop/        Tauri shell + React UI
apps/android-scout/  on-device read-only Scout app (CanIFlash), no permissions, offline
crates/transport/    typed adb and fastboot calls, the only place processes start
crates/probe/        builds the device profile and redacted scout/diagnostic reports
crates/registry/     signed device and ROM recipes + revocable pinned key tables
crates/vault/        verified artifact downloads, SHA-256 checks, private staging, and local backups
crates/inspect/      pure read-only local ROM/image/add-on parser (L3/L2/L1/L0 under S3 / D-011)
crates/sources/      official HTTPS ROM source connectors and signed Telegram Path B manifest verifier
crates/signer/       isolated offline Ed25519 signing/verification CLI (never linked into rompilot-desktop)
crates/verdict/      (profile, registry) -> verdict
crates/planner/      verdict + trust tier + choice -> flash plan
crates/executor/     journaled state machine (rehearsal/sim until Step 5 physical gate)
crates/sim/          fake phone with fault injection (dev-sim only, excluded from release builds)
registry/            recipe data and schema
```

This is the current 11-crate workspace layout (`crates/sim` is gated out of release desktop builds and `crates/signer` is never linked into `rompilot-desktop`; Step 5 hardware execution stays frozen until Step 2 exits).

## Getting involved

Code, device testing, documentation and Hindi translation all help. Start with [`CONTRIBUTING.md`](CONTRIBUTING.md).

| File | Purpose |
|---|---|
| [`roadmap.md`](roadmap.md) | Scope, architecture, safety rules, exit gates |
| [`mind.md`](mind.md) | Current progress and decision log |
| [`prompt.md`](prompt.md) | Starting prompt for an AI coding agent |
| [`SECURITY.md`](SECURITY.md) | How to report a vulnerability |
| [`docs/security/key-ceremony.md`](docs/security/key-ceremony.md) | Offline registry & release public key ceremony runbook |
| [`docs/security/threat-model.md`](docs/security/threat-model.md) | Trust boundaries & STRIDE threat model (`v0.8 Armor`) |
| [`docs/security/signing-and-notarisation.md`](docs/security/signing-and-notarisation.md) | Installer signing, notarisation & build provenance guide |
| [`docs/guides/v0.9-public-beta.md`](docs/guides/v0.9-public-beta.md) | Public beta bilingual UI & opt-in success-rate guide (`v0.9`) |
| [`docs/guides/v0.9-incident-playbook.md`](docs/guides/v0.9-incident-playbook.md) | P0–P2 incident response & stock recovery playbook (`v0.9`) |
| [`docs/guides/v1.0-ga-readiness.md`](docs/guides/v1.0-ga-readiness.md) | Frozen `1.0.0` registry contract, signed auto-updater & GA readiness gate (`v1.0`) |

## FAQ

<details>
<summary><b>Why do I need a cable if the scan is wireless?</b></summary>

Wireless debugging runs inside Android. Unlocking and flashing happen after the phone leaves Android, where consumer phones offer no dependable Wi-Fi path.
</details>

<details>
<summary><b>Will installing a ROM erase my phone?</b></summary>

Yes. Unlocking the bootloader wipes user data. The planned backup covers media and files, <b>not</b> all app data.
</details>

<details>
<summary><b>Can it brick my phone?</b></summary>

Any flashing tool can. RomPilot aims to reduce that risk with strict matching, verification and a tested way back, and it will not claim a guarantee.
</details>

<details>
<summary><b>What stops working after unlocking?</b></summary>

Some banking, payment and streaming apps may refuse to run on an unlocked phone. Check the apps you depend on first.
</details>

<details>
<summary><b>Can it remove a Google account lock (FRP)?</b></summary>

No, and requests for it will be closed.
</details>

<details>
<summary><b>Maintainer setup</b></summary>

1. Push `main` and `dev`, including the hidden `.github/` folder.
2. Optional secrets: `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`, `TELEGRAM_TOPIC_ID`.
3. Optional macOS signing secrets (`APPLE_CERTIFICATE`, `APPLE_CERTIFICATE_PASSWORD`, `APPLE_SIGNING_IDENTITY`, `APPLE_ID`, `APPLE_PASSWORD`, `APPLE_TEAM_ID`), Windows Authenticode secrets (`WINDOWS_CERTIFICATE_BASE64`, `WINDOWS_CERTIFICATE_PASSWORD`), release signing key (`ROMPILOT_RELEASE_SIGNING_KEY`), and variable `REQUIRE_SIGNED_RELEASE=true` (see [`docs/security/signing-and-notarisation.md`](docs/security/signing-and-notarisation.md)).
4. Protect `main`: require the `PR gate` check and a review.
5. Enable Discussions and private vulnerability reporting.
6. Review [`LICENSE`](LICENSE) (GNU GPL-3.0) before accepting outside code.

Workflows skip or fail with a clear message until the code they need exists.
</details>

## Community

<div align="center">

<a href="https://github.com/virtual-atharvv/RomPilot/graphs/contributors">
  <img src="https://contrib.rocks/image?repo=virtual-atharvv/RomPilot" alt="Contributors">
</a>

<a href="https://star-history.com/#virtual-atharvv/RomPilot&Date">
  <img src="https://api.star-history.com/svg?repos=virtual-atharvv/RomPilot&type=Date" width="70%" alt="Star history">
</a>

</div>

## Acknowledgements

- [LineageOS](https://lineageos.org/) for open device documentation.
- [OpenAndroidInstaller](https://github.com/openandroidinstaller-dev/openandroidinstaller) for showing that guided installation is possible.
- [Gravitas](https://github.com/udaysharmadev/Gravitas), the engineering discipline used by the project's agent prompt.

## Licence and disclaimer

Licensed under **GNU GPL-3.0** (see [`LICENSE`](LICENSE)). RomPilot is not affiliated with Google or any phone maker. Android is a trademark of Google LLC. Modifying a phone's software may void its warranty and is done at your own risk.
