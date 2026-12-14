#!/usr/bin/env python3
"""Generate RomPilot release notes using GitHub's native API with git-log fallback. Standard library only."""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

START_MARKER = "<!-- rompilot-release-notes:start -->"
END_MARKER = "<!-- rompilot-release-notes:end -->"

CATEGORY_ORDER = (
    "⚠️ Safety-critical changes",
    "Breaking changes",
    "Device support",
    "Features",
    "Bug fixes",
    "Docs, CI and maintenance",
    "Other",
)

SAFETY_CRITICAL_PATH_RE = re.compile(
    r"^(crates/(transport|planner|executor|registry)|registry)/"
)
CONVENTIONAL_RE = re.compile(
    r"^(?P<type>[a-zA-Z]+)(?:\((?P<scope>[^)]+)\))?(?P<breaking>!)?:\s*(?P<desc>.+)$"
)
SHA256_LINE_RE = re.compile(r"^(?P<digest>[a-fA-F0-9]{64})\s+\*?(?P<filename>.+?)\s*$")
BREAKING_FOOTER_RE = re.compile(r"^BREAKING[ -]CHANGE:", re.MULTILINE)
GITHUB_SSH_OR_HTTPS_RE = re.compile(r"github\.com[:/](?P<repo>[^/]+/[^/.]+?)(?:\.git)?$")

MAX_FALLBACK_COMMITS = 200


def validate_git_ref(ref: str, label: str) -> str:
    """Reject empty-unsafe flags or control characters in git/gh ref strings."""
    cleaned = ref.strip()
    if not cleaned:
        return ""
    if cleaned.startswith("-") or any(ch.isspace() or ord(ch) < 32 for ch in cleaned):
        raise ValueError(f"Invalid {label} ref: {cleaned!r}")
    return cleaned


def run_cmd(
    args: list[str], cwd: Path, timeout: int = 30
) -> subprocess.CompletedProcess[str]:
    """Run an external command without shell interpolation."""
    return subprocess.run(
        args,
        cwd=cwd,
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
        timeout=timeout,
        check=False,
    )


def git_rev_parse_commit(repo_root: Path, ref: str) -> str | None:
    """Resolve a git ref to its commit SHA, or return None if unresolvable."""
    if not ref:
        return None
    res = run_cmd(
        ["git", "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}"],
        cwd=repo_root,
    )
    if res.returncode != 0:
        return None
    sha = res.stdout.strip()
    return sha or None


def infer_github_repo(repo_root: Path) -> str:
    """Resolve owner/repo from environment or origin remote URL."""
    env_repo = (
        os.environ.get("GH_REPO") or os.environ.get("GITHUB_REPOSITORY") or ""
    ).strip()
    if env_repo:
        return env_repo
    res = run_cmd(["git", "remote", "get-url", "origin"], cwd=repo_root)
    if res.returncode == 0:
        match = GITHUB_SSH_OR_HTTPS_RE.search(res.stdout.strip())
        if match:
            return match.group("repo")
    return ""


def resolve_target(
    repo_root: Path, release_tag: str, input_tag: str, release_target: str
) -> tuple[str, str]:
    """Resolve (target_tag, git_target_ref) in priority order."""
    target_tag = ""
    if release_tag:
        target_tag = validate_git_ref(release_tag, "release tag")
    elif input_tag:
        target_tag = validate_git_ref(input_tag, "input tag")
    else:
        desc = run_cmd(
            ["git", "describe", "--tags", "--abbrev=0", "--match", "v*.*.*", "HEAD"],
            cwd=repo_root,
        )
        if desc.returncode == 0 and desc.stdout.strip():
            target_tag = desc.stdout.strip()
        else:
            tags = run_cmd(
                ["git", "tag", "-l", "v*.*.*", "--sort=-v:refname"],
                cwd=repo_root,
            )
            if tags.returncode == 0:
                lines = [line.strip() for line in tags.stdout.splitlines() if line.strip()]
                if lines:
                    target_tag = lines[0]
        if not target_tag:
            target_tag = "HEAD"

    safe_release_target = validate_git_ref(release_target, "release target")
    if target_tag == "nightly" and safe_release_target and git_rev_parse_commit(repo_root, safe_release_target):
        git_target_ref = safe_release_target
    elif git_rev_parse_commit(repo_root, target_tag):
        git_target_ref = target_tag
    elif safe_release_target and git_rev_parse_commit(repo_root, safe_release_target):
        git_target_ref = safe_release_target
    else:
        git_target_ref = "HEAD"

    return target_tag, git_target_ref


def resolve_previous_tag(
    repo_root: Path,
    target_tag: str,
    git_target_ref: str,
    input_previous_tag: str,
) -> str | None:
    """Resolve previous v*.*.* tag from explicit input or git ancestor history."""
    if input_previous_tag:
        return validate_git_ref(input_previous_tag, "previous tag")

    describe_args = ["git", "describe", "--tags", "--abbrev=0", "--match", "v*.*.*"]
    if target_tag and target_tag != "HEAD":
        describe_args.extend(["--exclude", target_tag])
    describe_args.append(git_target_ref)
    desc = run_cmd(describe_args, cwd=repo_root)
    if desc.returncode == 0 and desc.stdout.strip():
        candidate = desc.stdout.strip()
        if candidate != target_tag:
            return candidate

    target_sha = git_rev_parse_commit(repo_root, git_target_ref)
    merged = run_cmd(
        ["git", "tag", "-l", "v*.*.*", "--merged", git_target_ref, "--sort=-v:refname"],
        cwd=repo_root,
    )
    if merged.returncode == 0:
        for line in merged.stdout.splitlines():
            candidate = line.strip()
            if not candidate or candidate == target_tag:
                continue
            cand_sha = git_rev_parse_commit(repo_root, candidate)
            if target_sha and cand_sha == target_sha:
                continue
            return candidate

    return None


def fetch_release_info(repo_root: Path, gh_repo: str, target_tag: str) -> dict | None:
    """Best-effort fetch of existing GitHub release metadata."""
    if not gh_repo or not target_tag or target_tag == "HEAD":
        return None
    res = run_cmd(
        [
            "gh",
            "release",
            "view",
            target_tag,
            "--repo",
            gh_repo,
            "--json",
            "tagName,name,body,isDraft,isPrerelease,url,assets",
        ],
        cwd=repo_root,
    )
    if res.returncode != 0 or not res.stdout.strip():
        return None
    try:
        return json.loads(res.stdout)
    except json.JSONDecodeError:
        return None


def download_release_checksums(
    repo_root: Path, gh_repo: str, target_tag: str, release_info: dict | None
) -> str | None:
    """Best-effort download of SHA256SUMS asset from an existing GitHub release."""
    if not release_info or not gh_repo or not target_tag or target_tag == "HEAD":
        return None
    assets = release_info.get("assets") or []
    asset_name = next(
        (
            asset.get("name")
            for asset in assets
            if isinstance(asset, dict) and str(asset.get("name", "")).upper() == "SHA256SUMS"
        ),
        None,
    )
    if not asset_name:
        return None

    with tempfile.TemporaryDirectory(prefix="rompilot-sums-") as tmpdir:
        res = run_cmd(
            [
                "gh",
                "release",
                "download",
                target_tag,
                "--repo",
                gh_repo,
                "--pattern",
                str(asset_name),
                "--dir",
                tmpdir,
            ],
            cwd=repo_root,
        )
        if res.returncode != 0:
            return None
        downloaded = Path(tmpdir) / str(asset_name)
        if not downloaded.is_file():
            return None
        return downloaded.read_text(encoding="utf-8", errors="replace")


def has_pr_entries(body: str) -> bool:
    """Return True when GitHub generate-notes output contains PR list items."""
    for line in body.splitlines():
        stripped = line.lstrip()
        if stripped.startswith("* ") or stripped.startswith("- "):
            return True
    return False


def fetch_github_generated_notes(
    repo_root: Path,
    gh_repo: str,
    target_tag: str,
    target_commitish: str | None,
    previous_tag: str | None,
) -> str | None:
    """Call GitHub's releases/generate-notes API; return body only if PR entries exist."""
    if not gh_repo or not target_tag or target_tag == "HEAD":
        return None

    args = [
        "gh",
        "api",
        f"repos/{gh_repo}/releases/generate-notes",
        "--method",
        "POST",
        "-f",
        f"tag_name={target_tag}",
    ]
    if target_commitish:
        args.extend(["-f", f"target_commitish={target_commitish}"])
    if previous_tag:
        args.extend(["-f", f"previous_tag_name={previous_tag}"])

    res = run_cmd(args, cwd=repo_root)
    if res.returncode != 0 or not res.stdout.strip():
        return None
    try:
        payload = json.loads(res.stdout)
    except json.JSONDecodeError:
        return None
    body = str(payload.get("body") or "").strip()
    if not body or not has_pr_entries(body):
        return None
    return body


def collect_git_commits(
    repo_root: Path, git_target_ref: str, previous_tag: str | None
) -> tuple[list[dict], int, bool]:
    """Collect non-merge commits and changed paths between previous_tag and git_target_ref."""
    target_sha = git_rev_parse_commit(repo_root, git_target_ref)
    if not target_sha:
        return [], 0, False

    prev_sha = git_rev_parse_commit(repo_root, previous_tag) if previous_tag else None
    if previous_tag and prev_sha:
        if prev_sha == target_sha:
            return [], 0, False
        rev_range = f"{previous_tag}..{git_target_ref}"
    else:
        rev_range = git_target_ref

    count_res = run_cmd(
        ["git", "rev-list", "--count", "--no-merges", rev_range],
        cwd=repo_root,
    )
    total_count = int(count_res.stdout.strip()) if count_res.returncode == 0 and count_res.stdout.strip().isdigit() else 0

    log_res = run_cmd(
        [
            "git",
            "log",
            "--no-merges",
            "-n",
            str(MAX_FALLBACK_COMMITS),
            "--format=%x1e%H%x1f%h%x1f%an%x1f%s%x1f%b%x1d",
            "--name-only",
            rev_range,
            "--",
        ],
        cwd=repo_root,
    )
    if log_res.returncode != 0:
        return [], total_count, False

    commits: list[dict] = []
    for raw_record in log_res.stdout.split("\x1e"):
        record = raw_record.strip("\n")
        if not record:
            continue
        meta_part, _, files_part = record.partition("\x1d")
        fields = meta_part.split("\x1f")
        if len(fields) < 5:
            continue
        sha, short_sha, author, subject, body = (
            fields[0].strip(),
            fields[1].strip(),
            " ".join(fields[2].split()),
            " ".join(fields[3].split()),
            fields[4].strip(),
        )
        files = [line.strip() for line in files_part.splitlines() if line.strip()]
        commits.append(
            {
                "sha": sha,
                "short_sha": short_sha,
                "author": author,
                "subject": subject,
                "body": body,
                "files": files,
            }
        )

    truncated = total_count > len(commits)
    return commits, total_count, truncated


def classify_commit(commit: dict) -> tuple[str, bool]:
    """Map a git commit to the categories defined in .github/release.yml."""
    subject = commit["subject"]
    body = commit["body"]
    files = commit["files"]

    match = CONVENTIONAL_RE.match(subject)
    ctype = match.group("type").lower() if match else ""
    scope = (match.group("scope") or "").lower() if match else ""
    is_breaking = bool(match and match.group("breaking")) or bool(
        BREAKING_FOOTER_RE.search(body)
    )

    touches_safety_code = any(
        SAFETY_CRITICAL_PATH_RE.match(path) and not path.endswith(".md")
        for path in files
    )
    is_safety_critical = (
        touches_safety_code
        or scope in {"safety", "security"}
        or "safety-critical" in body.lower()
    )

    if is_safety_critical:
        return "⚠️ Safety-critical changes", is_breaking
    if is_breaking:
        return "Breaking changes", is_breaking
    if scope in {"device", "device-support", "devices", "registry", "fleet"}:
        return "Device support", is_breaking
    if ctype == "feat":
        return "Features", is_breaking
    if ctype in {"fix", "revert"}:
        return "Bug fixes", is_breaking
    if ctype in {
        "docs",
        "ci",
        "chore",
        "build",
        "style",
        "refactor",
        "perf",
        "test",
        "deps",
    }:
        return "Docs, CI and maintenance", is_breaking
    return "Other", is_breaking


def format_fallback_changelog(
    repo_root: Path,
    commits: list[dict],
    total_count: int,
    truncated: bool,
    gh_repo: str,
    target_tag: str,
    git_target_ref: str,
    previous_tag: str | None,
) -> str:
    """Render grouped Conventional Commit notes matching .github/release.yml categories."""
    grouped: dict[str, list[str]] = {cat: [] for cat in CATEGORY_ORDER}
    for commit in commits:
        category, is_breaking = classify_commit(commit)
        prefix = (
            "**[BREAKING]** "
            if is_breaking and category != "Breaking changes"
            else ""
        )
        grouped[category].append(
            f"- {prefix}{commit['subject']} (`{commit['short_sha']}`)"
        )

    lines: list[str] = [
        "## What's Changed",
        "",
        "> _Generated from git commit history via Conventional Commits fallback (no GitHub PR release-note entries matched this range)._",
    ]

    any_entries = False
    for category in CATEGORY_ORDER:
        entries = grouped[category]
        if not entries:
            continue
        any_entries = True
        lines.extend(["", f"### {category}", *entries])

    if not any_entries:
        lines.extend(["", "_No non-merge commits found in this range._"])
    elif truncated:
        lines.extend(
            ["", f"_Showing latest {len(commits)} of {total_count} non-merge commits._"]
        )

    if gh_repo and previous_tag:
        compare_end = (
            target_tag
            if target_tag != "HEAD"
            else git_rev_parse_commit(repo_root, git_target_ref) or git_target_ref
        )
        if compare_end and compare_end != previous_tag:
            lines.extend(
                [
                    "",
                    f"**Full Changelog**: https://github.com/{gh_repo}/compare/{previous_tag}...{compare_end}",
                ]
            )

    return "\n".join(lines).strip()


def format_checksums_section(checksums_text: str | None) -> str:
    """Format SHA256SUMS entries as a Markdown table, or note absence honestly."""
    heading = "### Checksums (`SHA256SUMS`)"
    if not checksums_text or not checksums_text.strip():
        return f"{heading}\n\n_No `SHA256SUMS` asset was available for this release target._"

    rows: list[tuple[str, str]] = []
    unparsed: list[str] = []
    for raw_line in checksums_text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        match = SHA256_LINE_RE.match(line)
        if match:
            filename = match.group("filename").strip()
            digest = match.group("digest").lower()
            rows.append((filename, digest))
        else:
            unparsed.append(line)

    if rows:
        table_lines = [
            heading,
            "",
            "| Artifact | SHA-256 |",
            "| --- | --- |",
        ]
        for filename, digest in rows:
            safe_name = filename.replace("|", "\\|")
            table_lines.append(f"| `{safe_name}` | `{digest}` |")
        table_lines.extend(["", "Verify artifacts with `sha256sum -c SHA256SUMS`."])
        if unparsed:
            table_lines.extend(["", "```text", *unparsed, "```"])
        return "\n".join(table_lines)

    return "\n".join([heading, "", "```text", *unparsed, "```"])


def read_repo_context(repo_root: Path) -> dict[str, object]:
    """Read exact app version and registry attestation metadata from repository files."""
    app_name = "RomPilot"
    app_version = "unknown"
    tauri_conf = repo_root / "apps" / "desktop" / "src-tauri" / "tauri.conf.json"
    if tauri_conf.is_file():
        try:
            conf_data = json.loads(tauri_conf.read_text(encoding="utf-8"))
            app_name = str(conf_data.get("productName") or app_name)
            app_version = str(conf_data.get("version") or app_version)
        except (OSError, json.JSONDecodeError):
            pass

    registry_dir = repo_root / "registry"
    schema_families: list[str] = []
    schema_path = registry_dir / "recipe.schema.json"
    if schema_path.is_file():
        try:
            schema_data = json.loads(schema_path.read_text(encoding="utf-8"))
            enum_vals = (
                schema_data.get("properties", {}).get("family", {}).get("enum", [])
            )
            if isinstance(enum_vals, list):
                schema_families = [str(item) for item in enum_vals]
        except (OSError, json.JSONDecodeError):
            pass

    recipe_files: list[Path] = []
    attested_recipes = 0
    tested_units = 0
    if registry_dir.is_dir():
        for path in sorted(registry_dir.rglob("*")):
            if not path.is_file():
                continue
            if path.name in {"recipe.schema.json", "README.md"}:
                continue
            if path.suffix.lower() in {".json", ".yaml", ".yml"}:
                recipe_files.append(path)
                if path.suffix.lower() == ".json":
                    try:
                        recipe_data = json.loads(path.read_text(encoding="utf-8"))
                        att = recipe_data.get("hardware_attestation")
                        if isinstance(att, dict):
                            if att.get("hardware_attested") is True:
                                attested_recipes += 1
                            units = att.get("tested_units")
                            if isinstance(units, int) and units > 0:
                                tested_units += units
                    except (OSError, json.JSONDecodeError):
                        pass

    return {
        "app_name": app_name,
        "app_version": app_version,
        "recipe_count": len(recipe_files),
        "attested_recipes": attested_recipes,
        "tested_units": tested_units,
        "schema_families": schema_families,
    }


def format_safety_attestation_section(
    ctx: dict[str, object],
    target_tag: str,
    git_target_ref: str,
    target_sha: str | None,
    previous_tag: str | None,
    release_name: str,
    is_prerelease: bool,
) -> str:
    """Format an honest Pre-Alpha / Safety attestation notice from real repo metadata."""
    app_name = str(ctx["app_name"])
    app_version = str(ctx["app_version"])
    recipe_count = int(ctx["recipe_count"])
    attested_recipes = int(ctx["attested_recipes"])
    tested_units = int(ctx["tested_units"])
    schema_families = list(ctx["schema_families"])  # type: ignore[arg-type]

    short_sha = target_sha[:7] if target_sha else "unknown"
    families_text = ", ".join(f"`{fam}`" for fam in schema_families) if schema_families else "none declared"

    lines = ["### Pre-Alpha & Safety Attestation Notice", ""]
    if target_tag == "nightly" or is_prerelease:
        lines.append(
            "> **Pre-release warning:** Unstable build (`nightly` / pre-release). For testing only; verify all digests and do not use on a daily-driver device."
        )
        lines.append("")

    range_label = (
        f"`{previous_tag}..{target_tag}`"
        if previous_tag and previous_tag != target_tag
        else f"`{target_tag}`"
    )
    title_note = f" (`{release_name}`)" if release_name and release_name != target_tag else ""

    lines.extend(
        [
            f"- **Status:** Pre-Alpha ({app_name} desktop manifest `apps/desktop/src-tauri/tauri.conf.json` version `{app_version}`)",
            f"- **Target & range:** {range_label}{title_note} resolved at `{git_target_ref}` (`{short_sha}`)",
            f"- **Registry (`registry/`):** `{recipe_count}` curated device recipe file(s) present (`{attested_recipes}` hardware-attested, `{tested_units}` tested unit(s) recorded; schema families: {families_text}).",
            "- **Fail-closed safety (S1–S12):** Unsigned or missing device recipes fail closed (`UnknownDevice`). Simulator and golden tests do **not** replace physical hardware validation. Never flash without SHA-256 verification (S3), a verified stock restore image on disk (S4), and explicit consent (S12); never relock the bootloader automatically (S7).",
        ]
    )
    return "\n".join(lines)


def merge_release_body(existing_body: str, generated_block: str) -> str:
    """Idempotently replace marked notes while preserving manual release preface."""
    body = existing_body.replace("\r\n", "\n")
    start_idx = body.find(START_MARKER)
    end_idx = body.find(END_MARKER)

    if start_idx != -1 and end_idx != -1 and start_idx < end_idx:
        prefix = body[:start_idx].rstrip()
        suffix = body[end_idx + len(END_MARKER) :].strip()
        parts = []
        if prefix:
            parts.append(prefix)
        parts.append(generated_block)
        if suffix:
            parts.append(suffix)
        return "\n\n".join(parts) + "\n"

    stripped = body.strip()
    if not stripped:
        return generated_block + "\n"

    auto_match = re.search(r"(?:^|\n)(## What's Changed\b[\s\S]*)$", stripped)
    if auto_match and "**Full Changelog**:" in auto_match.group(1):
        prefix = stripped[: auto_match.start(1)].rstrip()
        if prefix:
            return f"{prefix}\n\n{generated_block}\n"
        return generated_block + "\n"

    return f"{stripped}\n\n{generated_block}\n"


def write_step_summary(summary_path_str: str, markdown: str, metadata_line: str) -> None:
    """Append generated notes to GITHUB_STEP_SUMMARY when running in Actions."""
    if not summary_path_str:
        return
    summary_path = Path(summary_path_str)
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    with summary_path.open("a", encoding="utf-8") as handle:
        handle.write(f"## Release Notes Summary\n\n{metadata_line}\n\n{markdown}\n")


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Generate RomPilot release notes with GitHub API + git-log fallback."
    )
    parser.add_argument(
        "--output",
        default="",
        help="Output Markdown path (defaults to dist/RELEASE_NOTES.md under repo root).",
    )
    parser.add_argument(
        "--checksums-file",
        default="",
        help="Optional local SHA256SUMS path to embed when not fetched from release assets.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Offline/dry-run mode: skip GitHub API calls and do not modify GitHub releases.",
    )
    parser.add_argument(
        "--no-apply",
        action="store_true",
        help="Generate notes without updating the GitHub release body.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv if argv is not None else sys.argv[1:])
    repo_root = Path(__file__).resolve().parents[2]

    event_name = (
        os.environ.get("GITHUB_EVENT_NAME") or os.environ.get("EVENT_NAME") or ""
    ).strip()
    gh_token = os.environ.get("GH_TOKEN", "").strip()
    gh_repo = infer_github_repo(repo_root)
    input_tag = os.environ.get("INPUT_TAG", "")
    input_previous_tag = os.environ.get("INPUT_PREVIOUS_TAG", "")
    input_apply = os.environ.get("INPUT_APPLY", "").strip().lower() == "true"
    release_tag = os.environ.get("RELEASE_TAG", "")
    release_name = os.environ.get("RELEASE_NAME", "").strip()
    release_target = os.environ.get("RELEASE_TARGET", "")
    release_prerelease = (
        os.environ.get("RELEASE_PRERELEASE", "").strip().lower() == "true"
    )

    try:
        target_tag, git_target_ref = resolve_target(
            repo_root, release_tag, input_tag, release_target
        )
        previous_tag = resolve_previous_tag(
            repo_root, target_tag, git_target_ref, input_previous_tag
        )
    except ValueError as err:
        print(f"Error: {err}", file=sys.stderr)
        return 1

    target_sha = git_rev_parse_commit(repo_root, git_target_ref)
    can_use_gh = (
        not args.dry_run
        and bool(gh_token)
        and bool(gh_repo)
        and shutil.which("gh") is not None
    )

    release_info = (
        fetch_release_info(repo_root, gh_repo, target_tag) if can_use_gh else None
    )
    is_prerelease = release_prerelease or bool(
        release_info and release_info.get("isPrerelease")
    )
    if not release_name and release_info:
        release_name = str(release_info.get("name") or "").strip()

    changelog_source = "git-log-fallback"
    changelog_body = None
    if can_use_gh:
        changelog_body = fetch_github_generated_notes(
            repo_root, gh_repo, target_tag, target_sha, previous_tag
        )
        if changelog_body:
            changelog_source = "github-generate-notes-api"

    if not changelog_body:
        commits, total_count, truncated = collect_git_commits(
            repo_root, git_target_ref, previous_tag
        )
        changelog_body = format_fallback_changelog(
            repo_root=repo_root,
            commits=commits,
            total_count=total_count,
            truncated=truncated,
            gh_repo=gh_repo,
            target_tag=target_tag,
            git_target_ref=git_target_ref,
            previous_tag=previous_tag,
        )

    checksums_text = (
        download_release_checksums(repo_root, gh_repo, target_tag, release_info)
        if can_use_gh
        else None
    )
    if not checksums_text and args.checksums_file:
        local_sums = Path(args.checksums_file)
        if local_sums.is_file():
            checksums_text = local_sums.read_text(encoding="utf-8", errors="replace")

    checksums_section = format_checksums_section(checksums_text)
    repo_ctx = read_repo_context(repo_root)
    safety_section = format_safety_attestation_section(
        ctx=repo_ctx,
        target_tag=target_tag,
        git_target_ref=git_target_ref,
        target_sha=target_sha,
        previous_tag=previous_tag,
        release_name=release_name,
        is_prerelease=is_prerelease,
    )

    inner_markdown = "\n\n".join(
        [changelog_body.strip(), checksums_section.strip(), safety_section.strip()]
    )
    marked_block = f"{START_MARKER}\n{inner_markdown}\n{END_MARKER}"

    output_path = (
        Path(args.output)
        if args.output
        else repo_root / "dist" / "RELEASE_NOTES.md"
    )
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(marked_block + "\n", encoding="utf-8")

    should_apply = (
        not args.dry_run
        and not args.no_apply
        and (event_name == "release" or input_apply)
    )
    applied = False
    if should_apply:
        if not can_use_gh or target_tag == "HEAD":
            print(
                f"Cannot apply release notes to target {target_tag!r} without gh auth and a release tag.",
                file=sys.stderr,
            )
            return 1
        existing_body = str((release_info or {}).get("body") or "")
        merged_body = merge_release_body(existing_body, marked_block)
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            suffix=".md",
            prefix="rompilot-release-body-",
            delete=False,
        ) as tmp_file:
            tmp_file.write(merged_body)
            tmp_path = Path(tmp_file.name)
        try:
            edit_res = run_cmd(
                [
                    "gh",
                    "release",
                    "edit",
                    target_tag,
                    "--repo",
                    gh_repo,
                    "--notes-file",
                    str(tmp_path),
                ],
                cwd=repo_root,
            )
            if edit_res.returncode != 0:
                print(
                    f"Failed to update release {target_tag}: {edit_res.stderr.strip()}",
                    file=sys.stderr,
                )
                return 1
            applied = True
        finally:
            tmp_path.unlink(missing_ok=True)

    metadata_line = (
        f"- **Target:** `{target_tag}` (`{git_target_ref}`)\n"
        f"- **Previous tag:** `{previous_tag or 'none'}`\n"
        f"- **Changelog source:** `{changelog_source}`\n"
        f"- **Applied to release:** `{str(applied).lower()}`\n"
        f"- **Output:** `{output_path}`"
    )
    if not args.dry_run:
        write_step_summary(
            os.environ.get("GITHUB_STEP_SUMMARY", ""),
            marked_block,
            metadata_line,
        )

    print(
        f"Generated release notes for {target_tag} "
        f"(previous={previous_tag or 'none'}, source={changelog_source}, applied={applied}) -> {output_path}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
