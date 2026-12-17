# Step 5: first real flash

Needs steps 1, 2 and 3. One reference phone, one ROM, USB.

"Fully automatic" means no commands and no technical choices. The user still enables OEM unlocking, confirms on the phone and consents to erasure.

## Build in this order
1. Connect the executor to `transport` with typed actions; the simulator stays as the second implementation of the same interface.
2. Dry run on the real phone: show every command, execute none that writes.
3. **Restore to stock** first, 5 times in a row.
4. Guided unlock, then install, with journal and preflight.
5. Deliberate interruptions, only at steps the recipe marks safe.
6. Only then enable the expert lane.

## Preflight (all must pass)
Identity matches in Android and fastboot; battery at least 60 %; anti-rollback known; stock image verified; ROM L2 or L3; host will not sleep; disk space; consent recorded.

## Acceptance criteria
- 5 of 5 physical restores, then 20 of 20 clean installs, logs kept.
- A second person completes recovery using only the guide.
- Nightly builds keep the write path disabled. It ships only in a clearly marked test build until the gates pass.
