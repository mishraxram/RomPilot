---
applyTo: "crates/**, apps/**, registry/**, .github/workflows/**"
description: "Code review guidelines for RomPilot"
---

# Code review

Review in this order. Any breach of `roadmap.md` S1–S12 is Critical.

## 1. Device safety (Critical)
- Unknown or unparsable device output must refuse, never default to "supported".
- Codename and model/SKU are checked in both Android and fastboot.
- Each flashed file is hashed from the same bytes that are sent (no check-then-swap gap).
- Destructive steps have preconditions, a postcondition, a journal entry and a recovery path.
- No automatic relock, no downgrade past anti-rollback, no unreviewed bootloader/modem writes.

## 2. Security (Critical/High)
- No shell strings; registry values never become arbitrary arguments or paths.
- Archive extraction rejects `..`, absolute paths and symlinks.
- Signatures are verified before parsing registry content as trusted; no downgrade to unsigned.
- Downloads use HTTPS with host allow-listing.
- Tauri capabilities stay minimal; no generic shell or filesystem access exposed to the UI.

## 3. Privacy (High)
- Serial, IMEI, account names and file names are redacted in logs and reports.
- No telemetry without opt-in.

## 4. Reliability (Medium)
- No `unwrap`/`expect` in transport, planner or executor. Timeouts on every external call.
- Cancellation and unplugged-cable cases are handled and tested.

## 5. UX honesty (Medium)
- Never claim "safe", "guaranteed" or "full backup". Data erasure is stated plainly before consent.

## Comment format
`[Critical|High|Medium|Low] Title` then **Problem**, **Impact**, **Suggested fix**.
