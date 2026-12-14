---
applyTo: "**"
description: "Pull request guidelines for RomPilot"
---

# Pull requests

- One concern per PR, Conventional Commit title, linked issue.
- The template is complete and CI is green.
- Safety-critical changes list the invariants touched and show test or simulator output.
- Recipe PRs include source URLs, SHA-256, firmware prerequisites and who tested on which physical unit. No hardware test means `experimental: true`.
- No binaries, ROM images, keys or secrets.
- Update `mind.md` when state or decisions change.
