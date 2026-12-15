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
> **RomPilot is in pre-alpha (`v0.1`–`v1.0 GA` software, simulator & security hardening ready on `pvt`). There is no production release yet.** Read-only wireless ADB pairing, discovery, redacted Scout reporting, offline Ed25519 signed-registry verification, frozen **`1.0.0` stable registry compatibility**, fail-closed verdicts, TOCTOU-free private staging & SHA-256 verification, **domain-separated Ed25519 + SHA-256 anti-rollback auto-updater**, simulator fault-injection rehearsal, USB Lifeline stock-recovery software, First Flight guided unlock/install software, **v0.7 Fleet** multi-family (`Pixel`, `Motorola`, `OnePlusGlobal`) software/simulators, **v0.8 Armor** threat modeling, CI signing/notarisation pipelines & `0` open internal P0/P1 audit fixes, **v0.9 Public beta** bilingual **English + हिन्दी** UI, Incident Response Playbook & offline opt-in beta ledger (`100/100` simulator runs), and **v1.0 GA** zero-brick exit gate software exist; **100 physical hardware opt-in installs (`0` real units tested)**, production signed recipes, maintainer signing secrets, and independent external third-party human review remain ahead before production GA.

## What is RomPilot?

Installing a custom ROM usually means matching device codenames by hand, reading old forum threads and hoping the downloaded file is the right one. RomPilot is a desktop app being built to replace that guesswork:

1. **Scan** your phone over wireless debugging, without changing anything on it.
2. **Explain** what it can run, what it cannot, and why.
3. **Install** a verified ROM over USB, asking you only for the taps your phone maker requires.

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
  subgraph wifi ["Over Wi-Fi, read-only on the phone"]
    A[Pair with wireless debugging] --> B[Scan the phone]
  end
  B --> C{Verdict}
  C -->|Blocked or unknown| X[Explain why and stop]
  C -->|Possible| D[Choose a ROM]
  D --> E[Download and verify ROM and stock image]
  E --> F[Back up your files]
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
| Pair and scan | Wi-Fi | Enable wireless debugging, scan a QR code or enter a pairing code |
| Verdict | None | Read it and pick a ROM |
| Download and verify | None | Wait |
| Back up | Wi-Fi | Choose what to keep |
| Unlock and install | **USB** | Enable OEM unlocking, confirm on the phone, consent to data erasure |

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

- No file is flashed unless its SHA-256 matches a signed registry entry.
- A verified stock restore image is on disk before the first destructive step.
- The bootloader is never relocked automatically.
- No bypassing of FRP, screen locks or carrier locks, and no unlock exploits.
- Registry data can select typed actions, never supply shell commands.
- Data is erased only after one explicit, plain-language consent.

The full set (S1 to S12) is in [`roadmap.md`](roadmap.md#2-safety-invariants-never-negotiable).

## Roadmap

**Current focus:** `v1.0 GA` software & simulator gates ready on `pvt` (frozen `1.0.0` registry schema, pure-Rust Ed25519 + SHA-256 anti-rollback auto-updater, final beta-window zero-brick readiness gate, and [GA Readiness Guide](docs/guides/v1.0-ga-readiness.md)); **100 physical beta opt-in installs (`0` real units tested)**, external third-party security review, and production signing secrets remain pending before tagging `v1.0.0`. **First useful release:** `v0.1` and `v0.2`, a scanner and verdict tool that cannot brick anything.

| Version | Name | Delivers | State |
|---|---|---|---|
| v0.0 | Bedrock | Workspace, CI, simulator | Done (`PR #1`) |
| v0.1 | Scout | Wireless pairing and read-only scan | Software + simulator ready; 10-phone hardware gate pending |
| v0.2 | Oracle | Signed registry and verdict engine | Software, golden fixtures, and "Why" UI ready (`dev`); production recipes pending |
| v0.3 | Vault | Verified downloads and file backup | Software, SHA-256/archive checks, and simulator UI ready (`dev`); live HTTPS/hardware pending |
| v0.4 | Rehearsal | Flash planner tested with fault injection | Simulator matrix (20/20), persistent journal, and UI ready (`dev`) |
| v0.5 | Lifeline | Restore to stock on one reference phone | Software, 5/5 simulator suite, USB probe, & recovery guide ready (`dev`); 0/5 physical restores pending |
| v0.6 | First Flight | First real custom ROM install | Software, 20/20 simulator suite, auto-rollback, & guide ready (`dev`); 0/20 physical installs pending |
| v0.7 | Fleet | Multi-family recipes (Motorola, global OnePlus) | Software, 3-family simulator gates, & guide ready (`dev`); per-family physical attestations pending |
| v0.8 | Armor | Threat model, signed installers, opt-in diagnostics, audit fixes | Software, threat model, signing CI, & 5/5 security gates ready (`dev`, `0` open internal P0/P1); external review & signing secrets pending |
| v0.9 | Public beta | Docs, Hindi + English UI, incident playbook, opt-in ledger | Software, EN/हिन्दी UI, playbook, & 100/100 simulator beta ledger ready (`dev`); 0/100 physical opt-in installs pending |
| v1.0 | General availability | Stable `1.0.0` registry format, Ed25519 signed auto-update, zero-brick GA gate | Software, signed updater, EN/हिन्दी UI, & simulator GA gates ready (`pvt`); physical beta window, audit & secrets pending |

Exit gates for every version are in [`roadmap.md`](roadmap.md).

## Architecture

```text
apps/desktop/        Tauri shell + React UI
crates/transport/    typed adb and fastboot calls, the only place processes start
crates/probe/        builds the device profile
crates/registry/     signed device and ROM recipes
crates/vault/        verified artifact downloads, SHA-256 checks, and local backups
crates/verdict/      (profile, registry) -> verdict
crates/planner/      verdict + your choice -> flash plan
crates/executor/     journaled state machine
crates/sim/          fake phone with fault injection
registry/            recipe data and schema
```

This is the current workspace layout (`v0.1`–`v1.0` add real device, security, bilingual UI, beta ledger, signed auto-update, stable `1.0.0` registry, and simulator behaviour crate by crate).

## Getting involved

Code, device testing, documentation and Hindi translation all help. Start with [`CONTRIBUTING.md`](CONTRIBUTING.md).

| File | Purpose |
|---|---|
| [`roadmap.md`](roadmap.md) | Scope, architecture, safety rules, exit gates |
| [`mind.md`](mind.md) | Current progress and decision log |
| [`prompt.md`](prompt.md) | Starting prompt for an AI coding agent |
| [`SECURITY.md`](SECURITY.md) | How to report a vulnerability |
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
