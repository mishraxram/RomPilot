#!/usr/bin/env python3
"""Send a build status message to a Telegram chat or topic. Standard library only."""

import html
import json
import os
import subprocess
import sys
import urllib.error
import urllib.request


def git(fmt: str) -> str:
    return subprocess.check_output(
        ["git", "log", "-1", f"--pretty=format:{fmt}"], text=True, encoding="utf-8"
    )


def build_message() -> str:
    server = os.environ.get("GITHUB_SERVER_URL", "https://github.com")
    repo = os.environ.get("GITHUB_REPOSITORY", "owner/repo")
    run_id = os.environ.get("GITHUB_RUN_ID", "")
    branch = os.environ.get("GITHUB_REF_NAME", "unknown")

    if os.environ.get("NOTIFY_STAGE", "start") == "result":
        status = os.environ.get("JOB_STATUS", "unknown")
        head = {"success": "✅ Build passed", "failure": "❌ Build failed"}.get(
            status, f"⚠️ Build {status}"
        )
    else:
        head = "🛠 Build started"

    # HTML mode needs only <, > and & escaped, so commit subjects cannot break the message.
    return (
        f"<b>{html.escape(head)}</b> · {html.escape(repo)} ({html.escape(branch)})\n"
        f"{html.escape(git('%s'))}\n"
        f"by {html.escape(git('%an'))} · "
        f'<a href="{server}/{repo}/commit/{git("%H")}">{git("%h")}</a> · '
        f'<a href="{server}/{repo}/actions/runs/{run_id}">run</a>'
    )


def main() -> int:
    payload = {"text": build_message(), "parse_mode": "HTML", "disable_web_page_preview": True}

    if "--dry-run" in sys.argv:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return 0

    token, chat_id = os.environ.get("BOT_TOKEN"), os.environ.get("CHAT_ID")
    if not token or not chat_id:
        print("Telegram secrets not configured; skipping.")
        return 0

    payload["chat_id"] = chat_id
    if os.environ.get("TOPIC_ID"):
        payload["message_thread_id"] = int(os.environ["TOPIC_ID"])

    request = urllib.request.Request(
        f"https://api.telegram.org/bot{token}/sendMessage",
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=20):
            print("Message sent.")
        return 0
    except urllib.error.HTTPError as err:  # never print the URL: it contains the token
        print(f"Telegram rejected the message: HTTP {err.code} {err.read().decode(errors='replace')}")
    except urllib.error.URLError as err:
        print(f"Could not reach Telegram: {err.reason}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
