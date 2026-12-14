# mind.md — RomPilot project memory

**Protocol (humans and agents):** read this first. After each task, update *Snapshot*, *Progress* and the *Session log*. Record only what was actually observed; write "not verified" otherwise. Append to logs, never rewrite history.

## Snapshot
- **Phase:** planning
- **Current milestone:** v0.0 Bedrock (not started)
- **Code:** none yet
- **Test hardware:** none selected
- **Blockers:** none
- **Next action:** run `prompt.md`

## Progress
| Version | Status | Evidence |
|---|---|---|
| v0.0 Bedrock | not started | - |
| v0.1 Scout | not started | - |
| v0.2 Oracle | not started | - |
| v0.3 Vault | not started | - |
| v0.4 Rehearsal | not started | - |
| v0.5 Lifeline | not started | - |
| v0.6 First Flight | not started | - |
| v0.7 Fleet | not started | - |
| v0.8 Armor | not started | - |
| v0.9 Public beta | not started | - |
| v1.0 GA | not started | - |

### v0.0 checklist
- [ ] Cargo workspace and crate skeletons
- [ ] Tauri 2 + React app in `apps/desktop`
- [ ] `sim` crate answers a fake scan
- [ ] CI green on a pull request
- [ ] `PR gate` set as required check on `main`
- [ ] ADRs for D-001 to D-005

## Decisions
| ID | Decision | Status | Why |
|---|---|---|---|
| D-001 | Wi-Fi for discovery only; USB for flashing | accepted (technical constraint) | No dependable wireless bootloader path |
| D-002 | Fail closed; verdicts carry evidence | proposed | A wrong "yes" can brick a phone |
| D-003 | Rust core + Tauri 2 | proposed | Cross-platform, typed, small |
| D-004 | LineageOS first | proposed | Public per-device metadata and docs |
| D-005 | GPL-3.0 licence | proposed | Keeps reuse from GPL-3.0 installers possible |

## Verified facts (2026-12-14)
- LineageOS 24 (Android 17) launched October 2026 with WebUSB flash tools: https://9to5google.com/2026/10/12/lineageos-24-launches-based-on-android-17-with-app-redesigns-and-simple-flash-tool/
- Samsung One UI 8+ unlock removal is widely reported, with no official statement: https://droid-developers.com/samsung-oem-unlocking-missing/
- Xiaomi HyperOS unlock needs an approved request; brand-by-brand status: https://droid-developers.com/bootloader-unlock-brands-2026/
- OpenAndroidInstaller releases: https://github.com/openandroidinstaller-dev/openandroidinstaller/releases
- Gravitas skill: https://github.com/udaysharmadev/Gravitas

## Open questions
1. Final product name?
2. Which physical test phone, and is it carrier-free?
3. Which second OEM family for v0.7?
4. Solo project or contributors (affects review rules)?

## Risk register
| Risk | Impact | Mitigation |
|---|---|---|
| Wrong recipe flashed | brick | S2, S3, hardware attestation |
| Vendor tightens unlocking | shrinking audience | verdict engine stays useful; review registry monthly |
| Anti-rollback trap | hard brick | S6, per-recipe minimum firmware |
| Registry or update channel compromised | mass harm | offline signing key, signature checks |
| User loses data | trust | consent, backup, honest limits |
| Driver problems on Windows | failed installs | preflight driver check |

## Session log
- **2026-12-14:** planning kit created (roadmap, prompt, workflows, templates). No application code written.

## Failure log
*(empty: record what failed, the diagnosis, and what changed before retrying)*
