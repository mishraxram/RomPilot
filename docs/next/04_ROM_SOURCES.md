# Step 4: ROM sources

## Connector contract
`search(codename) -> [project, version, android, url, size, sha256?, signature?, published_at, official]`

Connectors only **discover**. The inspector (step 3) decides trust.

| Order | Source | Note |
|---|---|---|
| 1 | LineageOS | Download API (`/api/v2/devices/{codename}/builds`); verify the live response shape. Verify signatures (`LineageOS/update_verifier`) |
| 2 | crDroid | Official device data; files are on SourceForge, so allow-list redirects |
| 3 | /e/OS | Official image server |
| 4 | GrapheneOS, CalyxOS | Pixel-focused; respect their install instructions and signing, or link to their installer |

Rules: HTTPS and allow-listed hosts; resumable downloads; cache metadata; honour rate limits and each project's terms; no HTML scraping when no permitted feed exists (link out instead). A source that fails shows as unavailable, never as "no ROM".

## Telegram
| Path | How | When |
|---|---|---|
| A. Drop the file | User downloads in their own Telegram app and drops it in | Now; nothing to scrape |
| B. Publisher opt-in | A channel owner adds the RomPilot bot as admin, or publishes a signed `rompilot.json` pointing to a hosted file with its SHA-256 | After step 3 |
| C. User's own account client | Reads channels the user follows | Not now; needs terms and security review |

Why: a bot cannot read a channel it does not administer, and the hosted Bot API downloads files only up to 20 MB, far below ROM size. Telegram's terms also restrict scraping. Do not harvest `t.me/s/` pages.

A Telegram post is never a trust signal. Its files are L1 unless a reviewed publisher key or official hash raises them. A channel's claim of "tested" is shown as a claim.

Publisher keys are added only through a reviewed registry change and can be revoked.

## Acceptance criteria
- LineageOS results for the reference phone match the official site.
- A tampered download and an off-list redirect are rejected.
- Telegram path B works with one consenting maintainer.
