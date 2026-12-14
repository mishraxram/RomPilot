# D-005: License RomPilot under GPL-3.0

- **Status:** Accepted (aligned with root `LICENSE` on 2026-12-14)
- **Date:** 2026-12-14

## Context

`mind.md` (D-005) and `README.md` proposed licensing RomPilot under **GPL-3.0** so RomPilot can remain license-compatible with existing GPL-3.0 open-source installers such as OpenAndroidInstaller (`https://github.com/openandroidinstaller-dev/openandroidinstaller/releases`, cited in `mind.md` Verified facts). Root `Cargo.toml` (`[workspace.package]`) declares `license = "GPL-3.0-only"`.

During initial `v0.0` setup, root `/LICENSE` held the `Apache-2.0` template from repository initialization. On 2026-12-14, root `/LICENSE` was replaced with the official GNU General Public License v3.0 text (`https://www.gnu.org/licenses/gpl-3.0.txt`) to resolve that mismatch.

## Decision

1. **Adopt `GPL-3.0` (`GPL-3.0-only`) as the project license** across root `LICENSE`, `Cargo.toml`, and `mind.md` (D-005) to preserve copyleft compatibility with GPL-3.0 installers such as OpenAndroidInstaller and ensure modifications to safety-critical flashing software stay open source.
2. **Audit dependency and asset licenses explicitly:** Record the license and compatibility of any new crate, npm package, `lineage_wiki` metadata (`roadmap.md` §1), or external binary (for example, Google `platform-tools` defaults to first-run download after user license acceptance rather than bundling; `roadmap.md` §1).

## Consequences

- **Positive:** Root `LICENSE`, `Cargo.toml`, `mind.md`, and ADR D-005 are now aligned under GNU GPLv3 (`GPL-3.0-only`), keeping code reuse/compatibility open with GPL-3.0 open-source Android installers like OpenAndroidInstaller (`mind.md` D-005).
- **Negative / Trade-offs:** GPL-3.0 imposes stronger copyleft obligations than Apache-2.0 and prevents bundling license-incompatible proprietary components (requiring separate user-accepted downloads for tools like Android SDK `platform-tools`).

## Alternatives considered

- **Apache-2.0 (previously present in root `LICENSE`):** Provides permissive terms and an explicit patent grant, but does not allow incorporating and redistributing GPL-3.0 code from projects like OpenAndroidInstaller under Apache-2.0 terms (`mind.md` D-005).
- **MIT:** Permissive and simple, but similarly prevents redistributing GPL-3.0 components under MIT and lacks Apache-2.0's explicit patent clause.
