# D-007: Offline Bilingual i18n (EN/HI), Opt-In Beta Outcome Ledger, and P0 Incident Freeze Protocol (`v0.9 Public beta`)

- **Status:** Accepted (`v0.9 Public beta` on branch `pvt`, 2026-12-15)
- **Date:** 2026-12-15

## Context

[`roadmap.md`](../../roadmap.md#3-versions) specifies `v0.9 Public beta` deliverables as **Docs, Hindi + English UI, incident playbook**, gated on **100 opt-in installs; success rate published**, with safety invariant **S12** requiring *one explicit, plain-language consent* before erasing user data and `.github/instructions/code-review.instructions.md` prohibiting silent telemetry or bloated third-party attack surfaces.

Before shipping a public beta:
1. Users uncomfortable with technical English must be able to read data-erasure (**S12**), stock-backup limitation (**v0.3**), and P0 never-relock (**S7**) warnings directly in clear **Devanagari हिन्दी (`hi`)** or **English (`en`)**.
2. Maintainers need a deterministic, auditable, opt-in outcome ledger and P0 incident intake workflow that cannot fabricate physical test counts (`hardware_tested_units`) or leak serials/IMEIs/paths into GitHub bug reports.

## Decision

1. **Zero-dependency typed EN/HI localization (`apps/desktop/src/i18n.ts`):** Bundle a compile-time-checked English/Hindi dictionary (`UiLocale = 'en' | 'hi'`) inside the React frontend, keeping `en` keys exhaustive across `hi` via TypeScript types and synchronizing `document.documentElement.lang` without adding external runtime i18n packages or network translation calls.
2. **Fail-Closed Opt-In Beta Outcome Ledger (`crates/probe/src/beta_ledger.rs`):** Record install outcomes only when `opt_in_consented: true` (`ProbeError::DiagnosticsOptInRequired` otherwise), compute integer basis-point success rates (`CleanSuccess`, `RecoveredToStock`, `UnrecoveredFailure`, `ConsentRefused`, `PreconditionRefused`), and keep `hardware_tested_units` separate from `simulator_only_records`.
3. **Structured Incident Playbook & P0 Recipe Freeze (`docs/guides/v0.9-incident-playbook.md`):** Trigger `freeze_recipe_recommended: true` automatically on any `P0` triage draft, embed **S7** (*never relock bootloader*) & **S4** (*verified stock recovery only*) instructions directly, and scrub all paths/IPv4/IPv6/sensitive tokens before Markdown/JSON preview.

## Consequences

- **Positive:** Plain-language consent and beta safety instructions become accessible in both English and हिन्दी with zero third-party supply-chain additions, and simulator verification of the `100`-run beta ledger guarantees deterministic accounting before hardware testing begins.
- **Trade-offs / Honest Limits:** Adding new UI keys requires maintaining parity across `en` and `hi` in `i18n.ts` (enforced by `tsc --noEmit`). Software simulation of `100` opt-in beta runs in `crates/sim::beta` tests ledger math and workflow logic only and does **not** fulfill the `100` physical-hardware opt-in beta install gate (`hardware_tested_units == 0`).
