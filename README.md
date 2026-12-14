# RomPilot (working codename)

Project kit: planning docs and GitHub automation. **No application code yet.**

Start with `roadmap.md`, then paste the prompt from `prompt.md` into your agent.

## GitHub setup
1. Create the repository, copy these files in (including the hidden `.github/` folder), push `main` and `dev`.
2. Optional secrets: `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`, `TELEGRAM_TOPIC_ID`.
3. Optional macOS signing secrets: `APPLE_CERTIFICATE`, `APPLE_CERTIFICATE_PASSWORD`, `APPLE_SIGNING_IDENTITY`, `APPLE_ID`, `APPLE_PASSWORD`, `APPLE_TEAM_ID`. Windows signing is not configured yet (v0.8).
4. Protect `main`: require the `PR gate` check and a review.
5. Choose and add a `LICENSE` (proposed: GPL-3.0).

Workflows skip or fail with a clear message until the code they need exists.
