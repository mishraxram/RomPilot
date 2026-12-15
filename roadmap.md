# RomPilot — Roadmap

> *RomPilot* is a working codename. Facts in this file were checked on **2026-12-14**; re-verify anything vendor-related before relying on it.

## 0. Product truth (read before writing any code)

| The wish | The reality | The design response |
|---|---|---|
| Flash over wireless debugging | Wireless ADB is served by Android itself. Flashing happens in bootloader, fastbootd or recovery, and consumer bootloaders give no dependable Wi-Fi path | **Wi-Fi to scan, USB cable to flash** |
| No user effort | OEM unlocking is toggled by hand, unlock is confirmed with physical keys, and unlocking erases the phone | Zero typing and zero technical decisions; only the taps the vendor forces, each guided on screen |
| Never fails | Cables, batteries, hardware faults and vendor changes cannot be eliminated | **Fail closed**, verify every step, keep a tested way back, publish the real success rate |
| Every phone | Samsung removed unlocking from One UI 8 (widely reported, not officially announced); Huawei, vivo and ASUS offer no public path; Xiaomi needs server approval; carrier variants are often locked | An honest **verdict** with the reason, including "not possible" |
| All custom ROMs | A ROM is safe only with a maintained build for the exact device | A curated, signed registry; no scraping forums |

### Prior art and the wedge
- **OpenAndroidInstaller**: open-source Windows/Linux/macOS guided installer (beta).
- **LineageOS 24** (October 2026): ships browser-based WebUSB flash tools.

Another one-click flasher is not a differentiator. RomPilot's wedge is (1) an evidence-backed compatibility verdict across ROM projects and (2) a journaled, resumable, safety-gated executor.

## 1. Architecture

```mermaid
flowchart LR
  A[Pair over Wi-Fi] --> B[Read-only scan] --> C{Verdict}
  C -- blocked / unknown --> X[Explain and stop]
  C -- supported --> D[Choose ROM] --> E[Download + verify ROM and stock image]
  E --> F[Back up user files] --> G[Plug in USB] --> H[Preflight]
  H --> I[Unlock: confirm on phone] --> J[Flash, journaled] --> K{Boots?}
  K -- yes --> L[Done]
  K -- no --> M[Recover to stock]
```

**Stack (proposed):** Tauri 2 + React/TypeScript UI, Rust core. Small installers, strong typing where mistakes brick phones.

```
apps/desktop/        Tauri shell (src-tauri/) + React UI
crates/transport/    typed adb/fastboot calls; the ONLY place processes are spawned
crates/probe/        DeviceProfile from getprop, dumpsys, fastboot getvar
crates/registry/     signed device + ROM recipes, signature and schema checks
crates/verdict/      pure function: (DeviceProfile, Registry) -> Verdict
crates/planner/      Verdict + choice -> FlashPlan
crates/executor/     journaled state machine
crates/sim/          fake phone with fault injection
registry/            recipes (YAML) + JSON Schema
```

- `Verdict`: `Supported | NeedsPrerequisite | UnlockBlocked | NoVerifiedRom | UnknownDevice`, each carrying evidence.
- `PlanStep`: `id, action (typed enum), preconditions, postcondition, on_failure, needs_user, destructive, interrupt_safe`.
- **platform-tools:** check the Android SDK licence before bundling Google's binaries. Default: fetch from Google on first run after the user accepts the licence.
- **Device data:** LineageOS `lineage_wiki/_data/devices/*.yml` is a strong seed (codename, install method, A/B, firmware prerequisites). Check its licence before vendoring.

## 2. Safety invariants (never negotiable)

| ID | Rule |
|---|---|
| S1 | Unknown device, state or response means refuse |
| S2 | Codename and model/SKU must match the recipe in Android **and** fastboot |
| S3 | Guided installs require L3 (signed registry/pinned project key) or L2 (official HTTPS source hash); L1 (metadata fits, unknown origin) is allowed only in the guarded expert lane; L0 is refused without override ([D-011](docs/adr/0011-drop-and-check-trust-levels-and-expert-lane.md)) |
| S4 | A verified stock restore image is on disk before the first destructive step |
| S5 | Battery ≥ 60 %, enough host disk, stable USB connection |
| S6 | Check anti-rollback data; never downgrade past it |
| S7 | Never relock the bootloader automatically |
| S8 | Never write bootloader or modem partitions unless a reviewed recipe requires it |
| S9 | Journal every destructive step before and after; resume or recover |
| S10 | No FRP, carrier-lock or screen-lock bypass; no unlock exploits |
| S11 | Registry data can select typed actions only, never supply shell commands |
| S12 | Data erasure needs one explicit, plain-language consent |

## 3. Versions

Ship in order. A version is done only when its **exit gate** passes with recorded evidence.

| Version | Name | Ships | Exit gate |
|---|---|---|---|
| v0.0 | Bedrock | Repo, workspace, CI, ADRs, simulator skeleton | CI green on PR; 3-OS build artifacts; simulator answers a fake scan |
| v0.1 | Scout | QR/code pairing, read-only scan, exportable report | 10 real phones scanned; zero write commands (enforced by test); serials redacted |
| v0.2 | Oracle | Signed registry, verdict engine, "why" screen | Golden tests for every verdict kind; wrong-codename and SKU fixtures refused |
| v0.3 | Vault | Resumable downloads, hash/signature checks, media/file backup | Corrupted and truncated files rejected; backup restore verified; UI states app data is *not* fully backed up |
| v0.4 | Rehearsal | Planner, executor, journal, dry-run, fault injection | Interrupting **every** step in the simulator resumes or lands in recovery |
| v0.5 | Lifeline | USB transport, restore-to-stock on **one** reference device | 5 consecutive restores succeed; recovery guide tested by a second person |
| v0.6 | First Flight | Unlock guidance + LineageOS install on the reference device | 20 consecutive clean installs, 0 unrecovered failures |
| v0.7 | Fleet | Second and third device families (e.g. Motorola, global OnePlus) | Each recipe attested on physical hardware; same gates per family |
| v0.8 | Armor | Threat model, signed installers, notarisation, opt-in diagnostics | External review of executor and registry trust; no open P0/P1 |
| v0.9 | Public beta | Docs, Hindi + English UI, incident playbook | 100 opt-in installs; success rate published |
| v1.0 | GA | Stable registry format, auto-update with signature checks | Zero unrecovered bricks in the final beta window |
| v1.x | Expansion | More ROM projects, community recipes, experimental GSI behind a warning | Per-recipe hardware attestation |

**Why Lifeline comes before First Flight:** build the undo before the do.

**Reference device:** a non-carrier, bootloader-unlockable Pixel with official LineageOS support (for example Pixel 6a, `bluejay`). Read its wiki page for firmware prerequisites and anti-rollback notes before buying a used one. Never use a daily-driver phone.

**MVP:** v0.1 + v0.2. A truthful "can this phone be flashed?" tool is useful on its own and cannot brick anything.

## 4. Non-goals
Bypassing locks or FRP, unlock exploits, Samsung One UI 8+ unlocking, iOS, rooting as a feature, flashing several phones at once.

## 5. Success metrics
Unrecovered bricks (target 0), install success per recipe, false "Supported" verdicts (target 0), median time to install, share of scans ending in a clear reason.
