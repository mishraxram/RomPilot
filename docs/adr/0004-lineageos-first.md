# D-004: LineageOS first

- **Status:** Proposed
- **Date:** 2026-12-14

## Context

RomPilot's compatibility verdict and safety-gated executor depend on curated, signed device recipes rather than unverified forum posts (`roadmap.md` §0). Supporting multiple custom ROM projects on day one would fragment recipe schemas, verification rules, and physical hardware testing before the core safety gates are proven.

LineageOS publishes structured per-device metadata (`lineage_wiki/_data/devices/*.yml`) covering codenames, install methods, A/B slot layouts, and firmware prerequisites (`roadmap.md` §1). Verified project notes (`mind.md`, 2026-12-14) also record that LineageOS 24 (Android 17) launched in October 2026 with app redesigns and browser-based WebUSB flash tools (`https://9to5google.com/2026/10/12/lineageos-24-launches-based-on-android-17-with-app-redesigns-and-simple-flash-tool/`).

## Decision

1. **Prioritize LineageOS as the first supported ROM project** through `v0.6` First Flight (`roadmap.md` §3), targeting an unlockable non-carrier reference Pixel with official LineageOS support (listed in `roadmap.md` §3 as e.g. Pixel 6a `bluejay`, with physical test hardware still to be confirmed in `mind.md`).
2. **Use `lineage_wiki/_data/devices/*.yml` and official LineageOS install documentation** as the reference metadata seed (`roadmap.md` §1), keeping RomPilot's value focused on its evidence-backed compatibility verdict, verified stock restore (`v0.5` Lifeline), and journaled executor (`roadmap.md` §0).
3. **Require license verification before vendoring:** Check the `lineage_wiki` repository license before copying or vendoring any device YAML metadata into `registry/` (`roadmap.md` §1).
4. **Defer additional ROM projects and experimental GSIs to `v1.x`** (`roadmap.md` §3), and continue requiring primary sources and physical hardware attestation for every non-experimental recipe (`CONTRIBUTING.md`).

## Consequences

- **Positive:** Accelerates schema and verdict development (`v0.2`) using standardized, primary-source metadata rather than ad-hoc manual scraping.
- **Positive:** Concentrates `v0.5`–`v0.6` validation (5 consecutive stock restores and 20 consecutive clean installs) on one well-documented ROM ecosystem before expanding to additional OEM families (`v0.7`) and ROMs (`v1.x`).
- **Negative / Trade-offs:** Users seeking other custom ROMs are out of scope until `v1.x` (`roadmap.md` §3).
- **Negative / Trade-offs:** Because LineageOS 24 already provides WebUSB flash tools (`mind.md`), RomPilot cannot rely on "one-click LineageOS flashing" alone and must differentiate through verdicts, backup/restore, and recovery safety (`roadmap.md` §0).

## Alternatives considered

- **Multi-ROM support from the initial milestone:** Rejected because per-ROM signing formats, recovery differences, and testing demands would delay proving the core safety architecture.
- **Generic System Images (GSIs) first:** Deferred to `v1.x` behind an explicit warning (`roadmap.md` §3) due to higher hardware-compatibility variance and weaker per-device verification.
