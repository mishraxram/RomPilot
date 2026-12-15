# D-011: Drop-and-check trust levels (L3/L2/L1/L0) and expert lane (amends invariant S3)

- **Status:** Accepted (amends [`roadmap.md`](../../roadmap.md#2-safety-invariants-never-negotiable) invariant **S3**)
- **Date:** 2026-12-16

## Context

Originally, invariant **S3** in [`roadmap.md`](../../roadmap.md) required: *"No file is flashed unless its SHA-256 matches a signed registry entry."*
While strong for fully curated guided releases, real custom-ROM users frequently already have a locally downloaded OTA `.zip`, fastboot `.zip`, legacy recovery `.zip`, bare `.img`, or add-on package (GApps / recovery) and first ask: *"Does this file actually fit my phone, why, and what could you not verify?"*

Pure local inspection of user-supplied files works **without flashing** and helps prevent wrong-variant bricks before anything is ever written—provided the trust boundary stays completely explicit and an unverified file whose metadata happens to match can **never** masquerade as registry-verified or official-hash-matched.

## Decision

1. **Amend Safety Invariant S3 (Four Explicit Trust Levels):**
   - **L3 (`Verified`):** Staged artifact SHA-256 matches a verified signed registry entry (`RomEntry`, checked against compiled-in pinned keys) or an independently verified pinned project signature. Allowed in guided installs once Step 5 prerequisites pass.
   - **L2 (`SourceMatched`):** Staged artifact SHA-256 matches an official hash published over HTTPS by a known origin (recorded with source URL/project attribution). Allowed in guided installs with source attribution displayed.
   - **L1 (`FitsUnknownOrigin`):** Parsed metadata (device codename/board/script assertions/add-on compatibility) matches the scanned device profile, **or** the file was edited even with valid metadata so its SHA-256 does not match any L2/L3 digest. **Refused in all guided flows.** Permitted solely in an explicit **Expert lane** enforcing every safeguard below.
   - **L0 (`Refused`):** Wrong codename/model/board/bootloader/baseband requirement, incoherent add-on architecture/Android SDK, bare `.img` lacking an L2 or L3 SHA-256 match, zip bomb, path traversal (`..`/absolute/backslash/drive prefix), symlink/hardlink entries, unreadable/corrupt archive, or ambiguous/unparsable `updater-script`. **Unconditional refusal with no override.**
2. **Strict Expert Lane Conditions for L1:**
   When real-device flashing is enabled in later milestones (Step 5+), an **L1** file may only be considered in an explicit Expert lane if ALL of the following hold:
   - Bootloader is already unlocked by the user;
   - A verified stock restore image is confirmed present on disk (**S4**);
   - Plain-language warning is displayed and acknowledged: *"This ROM is unverified and can read everything on the phone"*;
   - Explicit typed confirmation is entered by the user;
   - Critical partitions (**S8**: bootloader, modem, EFS, persist, partition table) are **never written**;
   - Execution is **never automatic** (no automatic guided flashing; `L0` and `L1` always fail closed in guided planning/execution).
3. **Inspection Without Execution & Anti-Escalation:**
   - Legacy `updater-script` assertions, `META-INF/com/android/metadata`, `payload_properties.txt`, `android-info.txt`, bare `.img` headers, and add-on manifests (`g.prop` / recovery props) are parsed **purely in Rust** and **never executed** (`flash_all` scripts inside vendor archives are never executed).
   - Internal archive files or zip certificates alone never raise trust above **L1**; only cryptographic SHA-256 verification against external L2/L3 sources can yield **L2** or **L3**.
   - Every user-supplied artifact is streamed into a **private `0700` read-only staged copy** while computing its SHA-256 once (`stage-then-inspect-and-hash`), eliminating check-then-swap TOCTOU races between inspection and any subsequent use of those exact bytes.

## Consequences

- **Positive:** Users get an honest, privacy-redacted Drop & Check answer (`Device`, `Firmware`, `Rollback`, `Origin`, `Not checked`) for local ROMs, fastboot bundles, legacy zips, bare images, and add-ons without any device write.
- **Positive:** Edited or trojanized ROMs carrying copied metadata remain bounded to **L1** (never elevated to L2/L3), and wrong-device/hostile archives fail closed cleanly as **L0**.
- **Negative / Trade-offs:** Adds a pure security-sensitive parser crate (`crates/inspect`) requiring strict decompressed byte budgets, compression-ratio bomb guards, traversal/symlink rejection, and deterministic corpus + mutation tests. Guided planners and executors must explicitly carry/enforce trust checks even for `L1`.
