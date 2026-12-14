# RomPilot — repository instructions

RomPilot scans an Android phone (wireless ADB, read-only), returns an evidence-backed custom ROM verdict, and installs a verified ROM over USB. A wrong write can permanently brick a phone or erase someone's data.

- Stack: Tauri 2 + React/TypeScript (`apps/desktop`), Rust workspace (`crates/*`), recipes in `registry/`.
- Sources of truth: `roadmap.md` (scope, safety invariants S1–S12) and `mind.md` (state).
- Checks: `cargo fmt --all --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked`; in `apps/desktop`: `npm run lint && npm run typecheck && npm test && npm run build`.
- Processes are spawned only in `crates/transport`, with argument arrays.
- Tests never touch real hardware; use `crates/sim`.
- Never suggest lock/FRP bypasses, unlock exploits or automatic relocking.
