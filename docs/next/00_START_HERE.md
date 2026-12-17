# Next steps: start here

Audit date: 2026-12-15, commit `cc0d657` on `main`.

## Where the project really is
**Working**
- CI is green and the `nightly` release carries installers for Windows, Linux and macOS.
- 90 Rust tests pass locally (Tauri crate and doctests excluded).
- Wireless pairing, discovery, read-only scan and a read-only USB probe call real `adb`/`fastboot`.
- `mind.md` honestly records zero physical devices tested.

**Simulator only**
- Every rehearsal, restore, install, fleet, beta and GA flow. The app has no command that writes to a real phone.
- `registry/` holds a schema and no recipes, so every real phone gets `UnknownDevice`.

## Findings
| ID | Severity | Finding | Evidence |
|---|---|---|---|
| F1 | P0 | A registry signed by **anyone** is accepted. The app sets `pinned_keys: []` and `allow_unpinned_custom_key: true`; the verdict checks only `SignatureStatus::Verified` | Reproduced: a random key gave `tier=CustomKeyUnpinned`, `Verified`, `Supported`. The UI shows a "Custom Key (Unpinned)" label, but the verdict stands |
| F2 | P0 | The update-manifest check uses the same unpinned-key policy | `apps/desktop/src-tauri/src/lib.rs`, `verify_signed_update_manifest` |
| F3 | P0 | Ed25519, SHA-512 and SHA-256 are hand-written. No flaw was found or looked for in depth; unaudited crypto should not be a flashing tool's root of trust | `crates/registry/src/crypto.rs`, `crates/vault/src/sha256.rs` |
| F4 | P1 | Installers ship no `adb`/`fastboot`; the app expects them on `PATH` | `crates/transport/src/lib.rs` |
| F5 | P1 | `v0.2` to `v1.0` were built before the `v0.1` hardware gate | `roadmap.md` says ship in order |
| F6 | P1 | The `Protect main` ruleset requires no status checks | recorded in `mind.md` |
| F7 | P2 | README speaks of `v1.0 GA` software; the app is `0.0.1`, titled "v0.1 Scout", and cannot flash | README, `tauri.conf.json` |
| F8 | P2 | `App.tsx` is 5,218 lines and mostly exposes simulator screens | `apps/desktop/src/App.tsx` |

"0 open internal P0/P1" is not accurate while F1 to F3 are open. No phone is at risk today because nothing can flash. F1 becomes dangerous the day flashing is wired.

## Order of work
| Step | File | Outcome |
|---|---|---|
| 1 | `01_STABILIZE.md` | Trust the trust chain; tell the truth |
| 2 | `02_FIRST_REAL_PHONE.md` | Real scans and the first real recipe |
| 3 | `03_DROP_AND_CHECK.md` | Users drop files and learn whether they fit |
| 4 | `04_ROM_SOURCES.md` | Fetch from official sources; safe Telegram support |
| 5 | `05_REAL_FLASH.md` | First real write to a spare phone |
| alongside | `06_STARTUP_PLAN.md` | Prove someone wants this |

Steps 3 and 4 can run in parallel after step 1. Step 5 needs 1, 2 and 3. **Freeze new roadmap versions until step 2 passes.**

## Agent prompt (use for each step, change the file name)
```text
Use the gravitas skill; add gravitas-highstakes for keys, trust, releases, repo settings or any device write.
Read mind.md, roadmap.md and docs/next/<STEP_FILE>. Do only that step.
Write the task contract from its acceptance criteria. Simulator results are never hardware evidence.
If a criterion needs me (hardware, keys, settings), stop and ask. Do not mark it done.
Report What changed, Evidence, Not verified, then VERDICT. Update mind.md.
```
