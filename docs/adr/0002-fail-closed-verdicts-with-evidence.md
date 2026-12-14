# D-002: Fail-closed verdicts with inspectable evidence

- **Status:** Proposed (adopted for v0.0 design; tracked as `proposed` in `mind.md`)
- **Date:** 2026-12-14

## Context

In custom ROM installation, a false "yes" can permanently brick a phone or erase user data (`mind.md` D-002). Real-world device eligibility also varies heavily by OEM, firmware, and carrier variant: for example, `mind.md` records reports that Samsung One UI 8+ removed OEM unlocking, Xiaomi HyperOS requires an approved unlock request, and several vendors offer no public unlock path (`roadmap.md` §0).

Users and reviewers need an honest, verifiable compatibility determination rather than heuristics or forum scraping (`roadmap.md` §0, §5).

## Decision

Implement the compatibility engine (`crates/verdict`) as a pure function `(DeviceProfile, Registry) -> Verdict` (`roadmap.md` §1) that fails closed and attaches inspectable evidence to every outcome:

1. **Structured verdict variants:** Return `Supported | NeedsPrerequisite | UnlockBlocked | NoVerifiedRom | UnknownDevice`, each carrying the evidence used to reach that conclusion (`roadmap.md` §1).
2. **Fail closed on ambiguity (S1):** Any unknown device, unexpected state, or unparsable `adb`/`fastboot` output must refuse—never fall back to `Supported` (`roadmap.md` §2).
3. **Dual-mode identity match (S2):** Recipe matching requires exact codename and model/SKU agreement in both Android (`getprop`/`dumpsys`) and `fastboot` (`fastboot getvar`).
4. **Signed integrity gate (S3):** Only signed, schema-validated registry entries (`crates/registry`) and SHA-256-verified images are eligible for `Supported` or flashing.
5. **Regression verification:** Maintain golden fixtures (`crates/verdict`, `settings-golden.yml`) covering every verdict variant and wrong-codename/wrong-SKU rejections (`roadmap.md` §3 `v0.2`).

## Consequences

- **Positive:** Prevents silent misidentification across regional/carrier SKUs and enforces invariants S1–S3 before any plan or destructive step is generated.
- **Positive:** Delivers standalone value in `v0.1`–`v0.2` ("can this phone be flashed, and why?") with target false-`Supported` rate of 0 (`roadmap.md` §5).
- **Negative / Trade-offs:** Unrecognized devices or unverified OEM variants receive `UnknownDevice` or `NoVerifiedRom` until a signed recipe and primary-source evidence exist.
- **Negative / Trade-offs:** Requires maintaining golden fixtures alongside schema or verdict logic changes (`settings-golden.yml`).

## Alternatives considered

- **Best-effort / permissive matching or scraping community forums:** Rejected because unverified builds or mismatched SKUs violate S1–S3 and risk bricking hardware (`roadmap.md` §0).
- **Opaque pass/fail result without evidence:** Rejected because users cannot act on prerequisites or understand OEM/carrier unlock blocks (`roadmap.md` §0–1).
