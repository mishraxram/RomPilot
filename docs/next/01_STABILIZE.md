# Step 1: stabilize

No new features. Close F1 to F4, F6 and F7.

## Tasks
1. **Audited crypto.** Replace the hand-written code with `ed25519-dalek` (strict verification) and `sha2`. Delete signing code from production paths; keep test signing behind a test-only feature. Existing golden and tamper tests must still pass.
2. **Pinned keys only.** Compile the registry and release public keys into the app, with key IDs and a revocation list. Release builds cannot accept a supplied key. A developer override, if needed, is a compile-time feature and yields verdict `Unverified`, never `Supported`.
3. **Offline signing key.** Generate it on a machine that is not the CI runner or the agent's. Keep an encrypted backup and write `docs/security/key-ceremony.md`. Registry and release keys are different keys.
4. **platform-tools.** On first run, show Google's licence, download from Google's official URL, verify, and use that absolute path. Never resolve `adb` from the working directory. Check the licence terms before considering bundling.
5. **Truth pass.** README states: scans work; flashing is not implemented. Version and window title agree. Move simulator screens behind a developer mode. Split `App.tsx` by screen.
6. **Repository.** Require `PR gate` and CodeQL in the ruleset (owner action).

## Acceptance criteria
- A test shows a bundle signed by an unknown key is **rejected**.
- No SHA-2 or curve arithmetic remains in the repository.
- A clean Windows machine with no Android tools can pair and scan.
- A deliberately failing PR cannot be merged.
- `mind.md` no longer claims zero open P0/P1 until the above is evidenced.

## Out of scope
New devices, new roadmap versions, flashing.
