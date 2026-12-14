#!/usr/bin/env python3
"""Send a build status message or release document to a Telegram chat/topic. Standard library only."""

import argparse
import html
import json
import mimetypes
import os
import subprocess
import sys
import urllib.error
import urllib.request
import uuid
from pathlib import Path

MAX_TELEGRAM_FILE_BYTES = 50_000_000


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


def encode_multipart_form(
    fields: dict[str, str], file_field: str, file_path: Path
) -> tuple[bytes, str]:
    boundary = f"----RomPilotBoundary{uuid.uuid4().hex}"
    chunks: list[bytes] = []
    for name, value in fields.items():
        chunks.append(f"--{boundary}\r\n".encode())
        chunks.append(f'Content-Disposition: form-data; name="{name}"\r\n\r\n'.encode())
        chunks.append(value.encode("utf-8"))
        chunks.append(b"\r\n")

    mime_type = mimetypes.guess_type(file_path.name)[0] or "application/octet-stream"
    safe_filename = file_path.name.replace('"', "")
    chunks.append(f"--{boundary}\r\n".encode())
    chunks.append(
        f'Content-Disposition: form-data; name="{file_field}"; filename="{safe_filename}"\r\n'.encode()
    )
    chunks.append(f"Content-Type: {mime_type}\r\n\r\n".encode())
    chunks.append(file_path.read_bytes())
    chunks.append(f"\r\n--{boundary}--\r\n".encode())
    return b"".join(chunks), f"multipart/form-data; boundary={boundary}"


def upload_document_dir(doc_dir: Path, dry_run: bool) -> int:
    if not doc_dir.is_dir():
        print(f"Document directory does not exist: {doc_dir}")
        return 1

    files = sorted(p for p in doc_dir.iterdir() if p.is_file())
    if dry_run:
        summary = [
            {
                "file": p.name,
                "bytes": p.stat().st_size,
                "within_50mb_limit": p.stat().st_size < MAX_TELEGRAM_FILE_BYTES,
            }
            for p in files
        ]
        print(json.dumps({"document_dir": str(doc_dir), "files": summary}, indent=2))
        return 0

    token, chat_id = os.environ.get("BOT_TOKEN"), os.environ.get("CHAT_ID")
    if not token or not chat_id:
        print("Telegram secrets not configured; skipping document upload.")
        return 0

    topic_id = os.environ.get("TOPIC_ID", "").strip()
    failed = False
    for path in files:
        if path.stat().st_size >= MAX_TELEGRAM_FILE_BYTES:
            print(f"{path.name} is too large ({path.stat().st_size} bytes); see the nightly release.")
            continue
        fields = {"chat_id": chat_id}
        if topic_id:
            fields["message_thread_id"] = str(int(topic_id))
        body, content_type = encode_multipart_form(fields, "document", path)
        request = urllib.request.Request(
            f"https://api.telegram.org/bot{token}/sendDocument",
            data=body,
            headers={"Content-Type": content_type},
        )
        try:
            with urllib.request.urlopen(request, timeout=60):
                print(f"Uploaded {path.name}.")
        except urllib.error.HTTPError as err:  # never print URL: it contains BOT_TOKEN
            print(
                f"::warning::Telegram upload rejected for {path.name}: HTTP {err.code} "
                f"{err.read().decode(errors='replace')}"
            )
            failed = True
        except urllib.error.URLError as err:
            print(f"::warning::Could not reach Telegram for {path.name}: {err.reason}")
            failed = True

    return 1 if failed else 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Telegram CI notifier for RomPilot.")
    parser.add_argument("--dry-run", action="store_true", help="Print payload without calling API.")
    parser.add_argument(
        "--document-dir",
        default="",
        help="Upload all files in directory via sendDocument using env BOT_TOKEN/CHAT_ID.",
    )
    args = parser.parse_args()

    if args.document_dir:
        return upload_document_dir(Path(args.document_dir), args.dry_run)

    payload = {"text": build_message(), "parse_mode": "HTML", "disable_web_page_preview": True}

    if args.dry_run:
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
