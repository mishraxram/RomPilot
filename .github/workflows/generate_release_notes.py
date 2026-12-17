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
from urllib.parse import quote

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

PR_MERGE_SUBJECT_RE = re.compile(
    r"^Merge pull request #(?P<num>\d+) from (?P<owner>[^/\s]+)/(?P<branch>.+)$"
)
PR_LINE_URL_RE = re.compile(
    r"^\s*[*-]\s+(?P<title>.+?)\s+by\s+@(?P<author>[A-Za-z0-9-]+)\s+in\s+(?P<url>https://\S+/pull/(?P<num>\d+))\s*$"
)
GITHUB_NOTES_TAIL_SPLIT_RE = re.compile(
    r"\n##\s+New Contributors\b[\s\S]*$|\n\*\*Full Changelog\*\*:[\s\S]*$",
    re.MULTILINE,
)

HIGHLIGHT_THEMES: tuple[tuple[str, str, set[str]], ...] = (
    (
        "### 🛡️ Safety, Signing & Trust Architecture",
        "Safety-critical enforcement, offline Ed25519 signing, and verified trust boundaries.",
        {
            "registry",
            "verdict",
            "signer",
            "planner",
            "executor",
            "armor",
            "ga",
            "lifeline",
            "oracle",
            "security",
            "safety",
            "first-flight",
            "rehearsal",
        },
    ),
    (
        "### 🔍 Device Discovery, Transport & Android Scout",
        "Read-only ADB/fastboot transport hardening, wireless/USB discovery, and on-device probing.",
        {"scout", "probe", "transport", "fleet", "adb", "fastboot"},
    ),
    (
        "### 📦 Drop & Check, Vault & ROM Sources",
        "Offline artifact inspection, TOCTOU staging, and official allowlisted ROM connectors.",
        {"inspect", "vault", "sources"},
    ),
    (
        "### 🎨 Desktop UI, Localization & Accessibility",
        "Workspace redesign, bilingual EN/हिन्दी support, and safer guided workflows.",
        {"ui", "desktop", "beta"},
    ),
    (
        "### 🧱 Build, Release Tooling & Documentation",
        "Cross-platform CI pipelines, release automation, security guides, and documentation.",
        {"ci", "release", "cross-platform", "macos", "docs", "readme", "mind", "chore", "stabilize", "test"},
    ),
)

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
            "tagName,name,body,isDraft,isPrerelease,url,assets,targetCommitish",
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


def git_reachable_shas(repo_root: Path, ref: str | None) -> set[str]:
    """Return all commit SHAs reachable from `ref`, or empty set when unresolved."""
    if not ref:
        return set()
    res = run_cmd(["git", "rev-list", ref], cwd=repo_root, timeout=60)
    if res.returncode != 0:
        return set()
    return {line.strip() for line in res.stdout.splitlines() if line.strip()}


def is_bot_login(login: str, user_type: str = "") -> bool:
    """Return True for GitHub bot accounts."""
    clean = login.strip().lower()
    return (
        not clean
        or user_type.strip().lower() == "bot"
        or clean.endswith("[bot]")
        or clean in {"copilot", "coderabbitai", "dependabot"}
    )


def parse_conventional_title(title: str) -> tuple[str, str, str]:
    """Return (type, scope, clean_description) for a PR or commit title."""
    cleaned = " ".join(title.split())
    match = CONVENTIONAL_RE.match(cleaned)
    if not match:
        return "", "", cleaned
    return (
        match.group("type").lower(),
        (match.group("scope") or "").lower(),
        match.group("desc").strip(),
    )


def normalize_pr_title_key(title: str) -> str:
    """Normalize PR/commit titles to detect identical promotion pairs across branches."""
    lower = " ".join(title.split()).lower()
    return re.sub(r"\s*\((dev|pvt)\s*->\s*(main|dev)\)\s*$", "", lower).strip()


def is_branch_promotion_wrapper(pr: dict) -> bool:
    """Identify bare dev->main wrapper PRs such as 'Dev' or 'Merge pull request'."""
    if pr.get("base") != "main" or pr.get("head") != "dev":
        return False
    norm = normalize_pr_title_key(str(pr.get("title") or ""))
    return norm in {"dev", "main", "dev to main", "sync dev to main"} or norm.startswith(
        ("merge branch", "chore(release):")
    )


def deduplicate_prs(prs: list[dict]) -> list[dict]:
    """Remove branch-promotion duplicates while preserving original contributor PRs."""
    non_promo = [
        pr for pr in prs if not (pr.get("base") == "main" and pr.get("head") == "dev")
    ]
    non_promo_titles = {normalize_pr_title_key(str(pr.get("title") or "")) for pr in non_promo}
    deduped: list[dict] = []
    seen_title_author: set[tuple[str, str]] = set()
    for pr in prs:
        norm = normalize_pr_title_key(str(pr.get("title") or ""))
        if is_branch_promotion_wrapper(pr) and non_promo:
            continue
        if (
            pr.get("base") == "main"
            and pr.get("head") == "dev"
            and norm in non_promo_titles
        ):
            continue
        key = (norm, str(pr.get("author") or "").lower())
        if key in seen_title_author:
            continue
        seen_title_author.add(key)
        deduped.append(pr)
    return deduped


def fetch_merged_prs_rest(repo_root: Path, gh_repo: str) -> list[dict]:
    """Fetch closed+merged non-bot PRs via GitHub REST API sorted oldest-first."""
    if not gh_repo:
        return []

    raw_items: list[dict] = []
    for page in range(1, 21):
        res = run_cmd(
            [
                "gh",
                "api",
                f"repos/{gh_repo}/pulls?state=closed&sort=created&direction=asc&per_page=100&page={page}",
            ],
            cwd=repo_root,
            timeout=45,
        )
        if res.returncode != 0 or not res.stdout.strip():
            break
        try:
            page_items = json.loads(res.stdout)
        except json.JSONDecodeError:
            break
        if not isinstance(page_items, list) or not page_items:
            break
        raw_items.extend(item for item in page_items if isinstance(item, dict))
        if len(page_items) < 100:
            break

    prs: list[dict] = []
    for item in raw_items:
        if not item.get("merged_at"):
            continue
        user = item.get("user") or {}
        login = str(user.get("login") or "").strip()
        user_type = str(user.get("type") or "")
        if is_bot_login(login, user_type):
            continue
        number = item.get("number")
        if not isinstance(number, int):
            continue
        base_ref = str((item.get("base") or {}).get("ref") or "")
        head_ref = str((item.get("head") or {}).get("ref") or "")
        labels = [
            str(lbl.get("name") or "").lower()
            for lbl in (item.get("labels") or [])
            if isinstance(lbl, dict) and lbl.get("name")
        ]
        prs.append(
            {
                "number": number,
                "title": " ".join(str(item.get("title") or "").split()),
                "author": login,
                "base": base_ref,
                "head": head_ref,
                "merge_commit_sha": str(item.get("merge_commit_sha") or "").strip(),
                "url": str(item.get("html_url") or f"https://github.com/{gh_repo}/pull/{number}"),
                "merged_at": str(item.get("merged_at") or ""),
                "labels": labels,
            }
        )
    prs.sort(key=lambda pr: pr["number"])
    return prs


def collect_git_merge_prs(
    repo_root: Path, gh_repo: str, target_ref: str, prior_shas: set[str]
) -> tuple[list[dict], list[dict]]:
    """Offline git-log fallback extracting PR merges and first-seen handles without emails."""
    log_res = run_cmd(
        [
            "git",
            "log",
            "--merges",
            "--reverse",
            "--format=%H%x1f%s%x1f%an",
            target_ref,
            "--",
        ],
        cwd=repo_root,
    )
    if log_res.returncode != 0:
        return [], []

    in_range: list[dict] = []
    before_range: list[dict] = []
    for raw_line in log_res.stdout.splitlines():
        parts = raw_line.split("\x1f")
        if len(parts) < 3:
            continue
        sha, subject, _author_name = parts[0].strip(), parts[1].strip(), parts[2].strip()
        match = PR_MERGE_SUBJECT_RE.match(subject)
        if not match:
            continue
        num = int(match.group("num"))
        login = match.group("owner").strip()
        branch = match.group("branch").strip()
        if is_bot_login(login):
            continue
        first_line_res = run_cmd(
            ["git", "log", "--no-merges", "-n", "1", "--format=%s", f"{sha}^1..{sha}^2"],
            cwd=repo_root,
        )
        title = (
            " ".join(first_line_res.stdout.strip().split())
            if first_line_res.returncode == 0 and first_line_res.stdout.strip()
            else subject
        )
        entry = {
            "number": num,
            "title": title,
            "author": login,
            "base": "main" if branch == "dev" else "dev",
            "head": branch,
            "merge_commit_sha": sha,
            "url": (
                f"https://github.com/{gh_repo}/pull/{num}"
                if gh_repo
                else f"#{num}"
            ),
            "merged_at": "",
            "labels": [],
        }
        if sha in prior_shas:
            before_range.append(entry)
        else:
            in_range.append(entry)

    return in_range, before_range


def select_release_prs(
    repo_root: Path,
    gh_repo: str,
    git_target_ref: str,
    previous_tag: str | None,
    can_use_gh: bool,
) -> tuple[list[dict], list[dict]]:
    """Return (deduped_prs_in_range, all_human_prs_before_previous_tag)."""
    target_shas = git_reachable_shas(repo_root, git_target_ref)
    prior_shas = git_reachable_shas(repo_root, previous_tag) if previous_tag else set()

    if can_use_gh:
        all_merged = fetch_merged_prs_rest(repo_root, gh_repo)
        if all_merged:
            before_prs: list[dict] = []
            in_range_prs: list[dict] = []
            for pr in all_merged:
                msha = pr.get("merge_commit_sha") or ""
                if not msha or msha not in target_shas:
                    continue
                if msha in prior_shas:
                    before_prs.append(pr)
                else:
                    in_range_prs.append(pr)
            return deduplicate_prs(in_range_prs), before_prs

    in_range, before_prs = collect_git_merge_prs(
        repo_root, gh_repo, git_target_ref, prior_shas
    )
    return deduplicate_prs(in_range), before_prs


def theme_for_pr_or_commit(title: str, labels: list[str] | None = None) -> str:
    """Assign a single cohesive highlight theme heading from PR title/scope/labels."""
    ctype, scope, desc = parse_conventional_title(title)
    label_set = {lbl.lower() for lbl in (labels or [])}
    lower_desc = desc.lower()

    if "safety-critical" in label_set or "breaking-change" in label_set:
        return HIGHLIGHT_THEMES[0][0]
    if scope in {"registry", "verdict", "signer", "planner", "executor", "armor", "ga", "lifeline", "oracle", "security", "safety"}:
        return HIGHLIGHT_THEMES[0][0]
    if scope in {"scout", "probe", "transport", "fleet", "adb", "fastboot"} or (
        scope == "desktop"
        and any(word in lower_desc for word in ("adb", "fastboot", "scout", "usb", "wifi", "wi-fi", "mdns"))
    ):
        return HIGHLIGHT_THEMES[1][0]
    if scope in {"inspect", "vault", "sources"}:
        return HIGHLIGHT_THEMES[2][0]
    if scope in {"ui", "desktop", "beta"}:
        return HIGHLIGHT_THEMES[3][0]
    if scope in {"ci", "release", "cross-platform", "macos", "docs", "readme", "mind", "chore", "stabilize", "test"}:
        return HIGHLIGHT_THEMES[4][0]
    if any(word in lower_desc for word in ("ed25519", "pinned", "signing", "crypto", "rollback", "trust")):
        return HIGHLIGHT_THEMES[0][0]
    if any(word in lower_desc for word in ("adb", "fastboot", "scout", "usb", "wifi", "wi-fi", "mdns", "caniflash")):
        return HIGHLIGHT_THEMES[1][0]
    if any(word in lower_desc for word in ("drop", "inspect", "source", "lineage", "telegram", "sha-256", "l2", "l3")):
        return HIGHLIGHT_THEMES[2][0]
    if any(word in lower_desc for word in ("ui", "desktop", "bilingual", "hindi", "badge", "theme")):
        return HIGHLIGHT_THEMES[3][0]
    if ctype in {"docs", "ci", "chore", "build", "test", "style", "refactor"}:
        return HIGHLIGHT_THEMES[4][0]
    return HIGHLIGHT_THEMES[1][0] if ctype == "fix" else HIGHLIGHT_THEMES[4][0]


def pr_ref_link(pr: dict) -> str:
    """Render concise `[#12](url)` or `#12` reference for a PR dict."""
    num = pr["number"]
    url = str(pr.get("url") or "")
    if url.startswith("https://"):
        return f"[#{num}]({url})"
    return f"#{num}"


def clean_pr_summary(title: str) -> str:
    """Strip conventional prefix from PR titles for clean readable bullet summaries."""
    _ctype, scope, desc = parse_conventional_title(title)
    text = desc or title.strip()
    if text:
        text = text[0].upper() + text[1:]
    if scope and scope not in text.lower():
        return f"**{scope}:** {text}"
    return text


def format_highlights_section(
    prs_in_range: list[dict],
    fallback_commits: list[dict],
    release_label: str,
) -> str:
    """Render themed ✨ Highlights with per-section Contributors attribution lines."""
    items: list[dict] = list(prs_in_range)
    if not items and fallback_commits:
        items = [
            {
                "number": c["short_sha"],
                "title": c["subject"],
                "author": c["author"],
                "url": "",
                "labels": [],
                "is_commit": True,
            }
            for c in fallback_commits
        ]

    if not items:
        return ""

    grouped: dict[str, list[dict]] = {heading: [] for heading, _, _ in HIGHLIGHT_THEMES}
    for item in items:
        theme = theme_for_pr_or_commit(item["title"], item.get("labels"))
        grouped[theme].append(item)

    authors_ordered: list[str] = []
    for item in items:
        author = str(item.get("author") or "").strip()
        if author and author not in authors_ordered:
            authors_ordered.append(author)

    count_noun = "PRs" if prs_in_range else "commits"
    contrib_count = len(authors_ordered)
    intro = (
        f"**{release_label}** brings **{len(items)} {count_noun}** across "
        f"**{contrib_count} contributor{'s' if contrib_count != 1 else ''}**, "
        "combining safety-critical hardening, device inspection, official source verification, "
        "desktop workspace redesign, and cross-platform CI stability."
    )

    lines: list[str] = [intro, "", "## ✨ Highlights"]
    theme_meta = {heading: subtitle for heading, subtitle, _ in HIGHLIGHT_THEMES}

    for heading, _subtitle, _scopes in HIGHLIGHT_THEMES:
        group = grouped[heading]
        if not group:
            continue
        lines.extend(["", heading, "", theme_meta[heading], ""])
        for entry in reversed(group):
            summary = clean_pr_summary(entry["title"])
            ref = f"(`{entry['number']}`)" if entry.get("is_commit") else f"({pr_ref_link(entry)})"
            lines.append(f"- {summary} {ref}")

        section_authors: list[str] = []
        for entry in group:
            author = str(entry.get("author") or "").strip()
            if not author:
                continue
            handle = author if entry.get("is_commit") and " " in author else f"@{author}"
            if handle not in section_authors:
                section_authors.append(handle)
        if section_authors:
            lines.extend(["", f"Contributors: {' '.join(section_authors)}"])

    return "\n".join(lines).strip()


def format_pr_highlights_and_contributors(
    prs_in_range: list[dict],
    prior_prs: list[dict],
    fallback_commits: list[dict],
    gh_repo: str,
    release_label: str,
) -> str:
    """Render 🔀 Pull Request Highlights, 🆕 New Contributors, and ❤️ Contributors thank-you block."""
    sections: list[str] = []

    if prs_in_range:
        by_author: dict[str, list[dict]] = {}
        for pr in prs_in_range:
            by_author.setdefault(pr["author"], []).append(pr)

        pr_hl_lines = ["### 🔀 Pull Request Highlights", ""]
        for author, author_prs in sorted(
            by_author.items(), key=lambda kv: (-len(kv[1]), kv[1][0]["number"])
        ):
            refs = ", ".join(pr_ref_link(p) for p in author_prs)
            summaries = "; ".join(
                clean_pr_summary(p["title"]).rstrip(".")
                for p in author_prs[-5:]
            )
            extra = f" _(plus {len(author_prs) - 5} earlier PRs)_" if len(author_prs) > 5 else ""
            pr_hl_lines.append(f"- **@{author}:**")
            pr_hl_lines.append(f"  - {summaries}{extra} ({refs}).")
        sections.append("\n".join(pr_hl_lines))

        prior_authors = {p["author"] for p in prior_prs}
        first_pr_by_author: dict[str, dict] = {}
        for pr in sorted(prs_in_range, key=lambda item: item["number"]):
            author = pr["author"]
            if author not in prior_authors and author not in first_pr_by_author:
                first_pr_by_author[author] = pr

        if first_pr_by_author:
            new_lines = ["## 🆕 New Contributors", ""]
            for author, first_pr in sorted(
                first_pr_by_author.items(), key=lambda kv: kv[1]["number"]
            ):
                new_lines.append(
                    f"- @{author} made their first contribution in {first_pr['url']}"
                )
            sections.append("\n".join(new_lines))

        thank_lines = [
            "## ❤️ Contributors",
            "",
            f"Thank you to everyone who contributed code, testing, security hardening, translations, and feedback for {release_label}:",
            "",
        ]
        ordered_authors = sorted(
            by_author.items(), key=lambda kv: (-len(kv[1]), kv[1][0]["number"])
        )
        for author, author_prs in ordered_authors:
            recent = author_prs[-5:]
            highlights_text = ", ".join(
                parse_conventional_title(p["title"])[2].rstrip(".")
                for p in recent
            )
            refs = ", ".join(pr_ref_link(p) for p in author_prs[-6:])
            more = f" (+{len(author_prs) - 6} earlier PRs)" if len(author_prs) > 6 else ""
            thank_lines.append(
                f"- **@{author}** — {highlights_text}{more} ({refs})."
            )

        roster = " · ".join(f"@{author}" for author, _ in ordered_authors)
        thank_lines.extend(["", roster])
        sections.append("\n".join(thank_lines))
        return "\n\n".join(sections)

    # Pure offline commit-only fallback (never leaks emails).
    by_git_author: dict[str, list[dict]] = {}
    for commit in fallback_commits:
        name = str(commit.get("author") or "").strip()
        if name:
            by_git_author.setdefault(name, []).append(commit)

    if by_git_author:
        thank_lines = [
            "## ❤️ Contributors",
            "",
            f"Thank you to everyone who contributed code, testing, and feedback for {release_label}:",
            "",
        ]
        for author, auth_commits in by_git_author.items():
            refs = ", ".join(f"`{c['short_sha']}`" for c in auth_commits[:5])
            thank_lines.append(
                f"- **{author}** — {len(auth_commits)} commit(s) ({refs})."
            )
        sections.append("\n".join(thank_lines))
    _ = gh_repo
    return "\n\n".join(sections)


def strip_github_notes_footer(changelog_body: str, deduped_prs: list[dict]) -> str:
    """Strip incomplete GitHub New Contributors / Full Changelog footer and duplicate PR rows."""
    cleaned = GENERATED_NOTES_COMMENT_RE.sub("", changelog_body).strip()
    cleaned = GITHUB_NOTES_TAIL_SPLIT_RE.sub("", cleaned).strip()

    if not deduped_prs:
        return cleaned

    keep_numbers = {pr["number"] for pr in deduped_prs}
    out_lines: list[str] = []
    pending_heading: str | None = None
    section_items: list[str] = []

    def flush_section() -> None:
        nonlocal pending_heading, section_items
        if pending_heading is not None:
            if section_items:
                out_lines.append(pending_heading)
                out_lines.extend(section_items)
        elif section_items:
            out_lines.extend(section_items)
        pending_heading = None
        section_items = []

    for line in cleaned.splitlines():
        if line.startswith("## "):
            flush_section()
            out_lines.append(line)
            continue
        if line.startswith("### "):
            flush_section()
            pending_heading = line
            continue
        m = PR_LINE_URL_RE.match(line)
        if m:
            pr_num = int(m.group("num"))
            if pr_num not in keep_numbers:
                continue
            section_items.append(line)
            continue
        if line.strip() or section_items:
            section_items.append(line)
    flush_section()

    # Trim trailing blank lines.
    while out_lines and not out_lines[-1].strip():
        out_lines.pop()
    return "\n".join(out_lines).strip()


def format_full_changelog_link(
    repo_root: Path,
    gh_repo: str,
    target_tag: str,
    git_target_ref: str,
    previous_tag: str | None,
) -> str:
    """Return canonical GitHub compare or commits link footer."""
    if not gh_repo:
        return ""
    if previous_tag:
        compare_end = (
            target_tag
            if target_tag != "HEAD"
            else git_rev_parse_commit(repo_root, git_target_ref) or git_target_ref
        )
        if compare_end and compare_end != previous_tag:
            return f"**Full Changelog**: https://github.com/{gh_repo}/compare/{previous_tag}...{compare_end}"
    if target_tag and target_tag != "HEAD":
        return f"**Full Changelog**: https://github.com/{gh_repo}/commits/{quote(target_tag, safe='')}"
    return ""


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


def classify_artifact(filename: str) -> tuple[int, str, str]:
    """Return (sort_rank, platform, human_type) for a release artifact filename."""
    lower = filename.lower()
    if lower.endswith("-setup.exe") or (lower.endswith(".exe") and "setup" in lower):
        return (0, "Windows", "NSIS Installer (`.exe`)")
    if lower.endswith(".exe"):
        return (0, "Windows", "Windows Binary (`.exe`)")
    if lower.endswith(".msi"):
        return (1, "Windows", "MSI Installer (`.msi`)")
    if lower.endswith(".dmg"):
        if "universal" in lower:
            return (2, "macOS", "Universal Disk Image (`.dmg`)")
        if "aarch64" in lower or "arm64" in lower:
            return (2, "macOS", "Apple Silicon Disk Image (`.dmg`)")
        if "x64" in lower or "x86_64" in lower:
            return (2, "macOS", "Intel Disk Image (`.dmg`)")
        return (2, "macOS", "Disk Image (`.dmg`)")
    if lower.endswith(".appimage"):
        return (3, "Linux", "AppImage (`x86_64`)")
    if lower.endswith(".deb"):
        return (4, "Linux", "Debian Package (`.deb`)")
    if lower.endswith(".rpm"):
        return (5, "Linux", "RPM Package (`.rpm`)")
    if lower == "sha256sums.sig":
        return (6, "Security", "Detached Signature (`.sig`)")
    if lower.endswith(".pem"):
        return (7, "Security", "Release Public Key (`.pem`)")
    return (8, "Other", "Release Asset")


def escape_markdown_table_cell(value: str) -> str:
    """Escape characters that could break Markdown table links or cells."""
    return value.replace("|", "\\|").replace("[", "\\[").replace("]", "\\]")


def format_artifact_link(filename: str, gh_repo: str, target_tag: str) -> str:
    """Return direct release download link when repo + tag are resolved, else code label."""
    safe_label = escape_markdown_table_cell(filename)
    if gh_repo and target_tag and target_tag != "HEAD":
        tag_enc = quote(target_tag, safe="")
        file_enc = quote(filename, safe="")
        url = f"https://github.com/{gh_repo}/releases/download/{tag_enc}/{file_enc}"
        return f"[`{safe_label}`]({url})"
    return f"`{safe_label}`"


def format_checksums_section(
    checksums_text: str | None,
    gh_repo: str = "",
    target_tag: str = "",
    has_sig: bool = False,
    macos_signed: str = "",
    windows_signed: str = "",
) -> str:
    """Format installer downloads + SHA256SUMS verification table cleanly."""
    heading = "### Downloads & Integrity (`SHA256SUMS`)"
    if not checksums_text or not checksums_text.strip():
        return f"{heading}\n\n_No `SHA256SUMS` asset was available for this release target._"

    rows: list[tuple[int, str, str, str, str]] = []
    unparsed: list[str] = []
    seen_names: set[str] = set()
    for raw_line in checksums_text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        match = SHA256_LINE_RE.match(line)
        if match:
            filename = match.group("filename").strip()
            digest = match.group("digest").lower()
            rank, platform, kind = classify_artifact(filename)
            if filename == "SHA256SUMS.sig":
                has_sig = True
            rows.append((rank, filename, platform, kind, digest))
            seen_names.add(filename)
        else:
            unparsed.append(line)

    if rows:
        rows.sort(key=lambda item: (item[0], item[1].lower()))
        table_lines = [
            heading,
            "",
            "| Platform | Package Type | Artifact | SHA-256 |",
            "| --- | --- | --- | --- |",
        ]
        for _rank, filename, platform, kind, digest in rows:
            artifact_cell = format_artifact_link(filename, gh_repo, target_tag)
            table_lines.append(
                f"| **{platform}** | {kind} | {artifact_cell} | `{digest}` |"
            )

        owner = gh_repo.split("/", 1)[0] if "/" in gh_repo else "virtual-atharvv"
        sample_asset = next(
            (r[1] for r in rows if r[2] in {"Linux", "Windows", "macOS"}),
            "RomPilot-*",
        )
        signing_bits: list[str] = []
        if macos_signed == "true":
            signing_bits.append("macOS: Developer ID signed & notarised")
        elif macos_signed == "false":
            signing_bits.append("macOS: unsigned build")
        if windows_signed == "true":
            signing_bits.append("Windows: Authenticode SHA-256 signed")
        elif windows_signed == "false":
            signing_bits.append("Windows: unsigned build")
        if has_sig:
            signing_bits.append("Checksums: `SHA256SUMS.sig` attached")
        if signing_bits:
            table_lines.extend(["", f"**Signing status:** {' · '.join(signing_bits)}."])

        verify_cmds = [
            "# 1. Verify file digests match SHA256SUMS",
            "sha256sum -c SHA256SUMS --ignore-missing",
            "",
            "# 2. Verify GitHub Actions SLSA build provenance",
            f"gh attestation verify {sample_asset} --owner {owner}",
        ]
        if has_sig or "ROMPILOT-RELEASE-PUBKEY.pem" in seen_names:
            verify_cmds.extend(
                [
                    "",
                    "# 3. Verify detached Ed25519 signature over SHA256SUMS",
                    "openssl pkeyutl -verify -pubin -inkey ROMPILOT-RELEASE-PUBKEY.pem \\",
                    "  -rawin -in SHA256SUMS -sigfile SHA256SUMS.sig",
                ]
            )

        table_lines.extend(
            [
                "",
                "<details>",
                "<summary><b>Verify downloads (SHA-256, Build Provenance &amp; Signatures)</b></summary>",
                "",
                "```bash",
                *verify_cmds,
                "```",
                "",
                "</details>",
            ]
        )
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


def format_release_header(
    ctx: dict[str, object],
    target_tag: str,
    git_target_ref: str,
    target_sha: str | None,
    previous_tag: str | None,
    release_name: str,
    is_prerelease: bool,
) -> str:
    """Render a clean release summary header at the top of release notes."""
    app_name = str(ctx["app_name"])
    app_version = str(ctx["app_version"])
    short_sha = target_sha[:7] if target_sha else "unknown"
    range_label = (
        f"`{previous_tag}..{target_tag}`"
        if previous_tag and previous_tag != target_tag
        else f"`{target_tag}`"
    )

    if target_tag == "nightly":
        title_line = f"## {app_name} Nightly (`{short_sha}`)"
        callout = (
            "> [!WARNING]\n"
            "> **Automated Nightly Pre-release (`nightly`):** Unstable build from `main` for simulator & QA testing only. "
            "Not attested on physical hardware; verify SHA-256 checksums before running."
        )
    elif is_prerelease:
        display_title = release_name if release_name else f"{app_name} {target_tag}"
        title_line = f"## {display_title}"
        callout = (
            "> [!NOTE]\n"
            f"> **Pre-release (`{target_tag}`):** Pre-alpha tagged build from `main` (`{short_sha}`). "
            "Physical hardware testing & external security review remain pending."
        )
    else:
        display_title = release_name if release_name else f"{app_name} {target_tag}"
        title_line = f"## {display_title}"
        callout = (
            "> [!NOTE]\n"
            f"> **Release `{target_tag}`:** Built from `main` (`{short_sha}`). "
            "Verify installer digests & build provenance before flashing any device."
        )

    meta_line = (
        f"**Tag:** `{target_tag}` · **Range:** {range_label} · "
        f"**Commit:** `{git_target_ref}` (`{short_sha}`) · **Desktop Manifest:** `v{app_version}`"
    )
    return "\n\n".join([title_line, callout, meta_line])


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
    recipe_count = int(ctx["recipe_count"])
    attested_recipes = int(ctx["attested_recipes"])
    tested_units = int(ctx["tested_units"])
    schema_families = list(ctx["schema_families"])  # type: ignore[arg-type]
    families_text = ", ".join(f"`{fam}`" for fam in schema_families) if schema_families else "none declared"
    _ = (target_tag, git_target_ref, target_sha, previous_tag, release_name, is_prerelease)

    lines = [
        "### Safety & Hardware Attestation Status",
        "",
        f"- **Curated Registry (`registry/`):** `{recipe_count}` curated device recipe file(s) (`{attested_recipes}` hardware-attested, `{tested_units}` tested unit(s); schema families: {families_text}).",
        "- **Fail-Closed Execution (S1–S12):** Unsigned or unmatched recipes refuse (`UnknownDevice`). Never flash without SHA-256 verification (S3), a verified stock image on disk (S4), and explicit consent (S12); never auto-relock the bootloader (S7).",
    ]
    return "\n".join(lines)


GENERATED_NOTES_COMMENT_RE = re.compile(
    r"(?:^|\n)<!--\s*Release notes generated using configuration in \.github/release\.yml[^\n]*-->\s*",
    re.MULTILINE,
)


def strip_autogenerated_notes_tail(text: str) -> str:
    """Remove redundant GitHub auto-generated release notes comments/blocks."""
    cleaned = GENERATED_NOTES_COMMENT_RE.sub("\n", text).strip()
    auto_match = re.search(
        r"(?:^|\n)(## What's Changed\b[\s\S]*)$", cleaned
    )
    if auto_match and (
        "**Full Changelog**:" in auto_match.group(1)
        or "### ⚠️ Safety-critical changes" in auto_match.group(1)
    ):
        cleaned = cleaned[: auto_match.start(1)].rstrip()
    return cleaned.strip()


def merge_release_body(existing_body: str, generated_block: str) -> str:
    """Idempotently replace marked notes while preventing duplicate changelogs."""
    body = existing_body.replace("\r\n", "\n")
    start_idx = body.find(START_MARKER)
    end_idx = body.find(END_MARKER)

    if start_idx != -1 and end_idx != -1 and start_idx < end_idx:
        prefix = strip_autogenerated_notes_tail(body[:start_idx])
        suffix = strip_autogenerated_notes_tail(body[end_idx + len(END_MARKER) :])
        parts = []
        if prefix:
            parts.append(prefix)
        parts.append(generated_block)
        if suffix:
            parts.append(suffix)
        return "\n\n".join(parts) + "\n"

    stripped = strip_autogenerated_notes_tail(body)
    if not stripped:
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
    if (
        target_tag == "nightly"
        and not release_target
        and release_info
        and isinstance(release_info.get("targetCommitish"), str)
    ):
        rel_commitish = validate_git_ref(str(release_info["targetCommitish"]), "release targetCommitish")
        if git_rev_parse_commit(repo_root, rel_commitish):
            git_target_ref = rel_commitish
            target_sha = git_rev_parse_commit(repo_root, git_target_ref)

    is_prerelease = release_prerelease or bool(
        release_info and release_info.get("isPrerelease")
    )
    if not release_name and release_info:
        release_name = str(release_info.get("name") or "").strip()

    prs_in_range, prior_prs = select_release_prs(
        repo_root=repo_root,
        gh_repo=gh_repo,
        git_target_ref=git_target_ref,
        previous_tag=previous_tag,
        can_use_gh=can_use_gh,
    )
    commits, total_count, truncated = collect_git_commits(
        repo_root, git_target_ref, previous_tag
    )

    changelog_source = "git-log-fallback"
    changelog_body = None
    if can_use_gh:
        changelog_body = fetch_github_generated_notes(
            repo_root, gh_repo, target_tag, target_sha, previous_tag
        )
        if changelog_body:
            changelog_source = "github-generate-notes-api"

    if not changelog_body:
        changelog_body = format_fallback_changelog(
            repo_root=repo_root,
            commits=commits,
            total_count=total_count,
            truncated=truncated,
            gh_repo="",
            target_tag=target_tag,
            git_target_ref=git_target_ref,
            previous_tag=previous_tag,
        )

    changelog_body = strip_github_notes_footer(changelog_body, prs_in_range)
    checksums_text = (
        download_release_checksums(repo_root, gh_repo, target_tag, release_info)
        if can_use_gh
        else None
    )
    if not checksums_text and args.checksums_file:
        local_sums = Path(args.checksums_file)
        if local_sums.is_file():
            checksums_text = local_sums.read_text(encoding="utf-8", errors="replace")

    macos_signed = os.environ.get("MACOS_SIGNED", "").strip().lower()
    windows_signed = os.environ.get("WINDOWS_SIGNED", "").strip().lower()
    has_sig = os.environ.get("HAS_CHECKSUM_SIG", "").strip().lower() == "true"

    repo_ctx = read_repo_context(repo_root)
    release_label = (
        release_name
        if release_name
        else (f"{repo_ctx['app_name']} Nightly" if target_tag == "nightly" else f"{repo_ctx['app_name']} {target_tag}")
    )
    header_section = format_release_header(
        ctx=repo_ctx,
        target_tag=target_tag,
        git_target_ref=git_target_ref,
        target_sha=target_sha,
        previous_tag=previous_tag,
        release_name=release_name,
        is_prerelease=is_prerelease,
    )
    highlights_section = format_highlights_section(
        prs_in_range=prs_in_range,
        fallback_commits=commits,
        release_label=release_label,
    )
    checksums_section = format_checksums_section(
        checksums_text,
        gh_repo=gh_repo,
        target_tag=target_tag,
        has_sig=has_sig,
        macos_signed=macos_signed,
        windows_signed=windows_signed,
    )
    safety_section = format_safety_attestation_section(
        ctx=repo_ctx,
        target_tag=target_tag,
        git_target_ref=git_target_ref,
        target_sha=target_sha,
        previous_tag=previous_tag,
        release_name=release_name,
        is_prerelease=is_prerelease,
    )
    contributors_section = format_pr_highlights_and_contributors(
        prs_in_range=prs_in_range,
        prior_prs=prior_prs,
        fallback_commits=commits,
        gh_repo=gh_repo,
        release_label=release_label,
    )
    full_changelog = format_full_changelog_link(
        repo_root=repo_root,
        gh_repo=gh_repo,
        target_tag=target_tag,
        git_target_ref=git_target_ref,
        previous_tag=previous_tag,
    )

    inner_markdown = "\n\n".join(
        part
        for part in (
            header_section.strip(),
            highlights_section.strip(),
            checksums_section.strip(),
            safety_section.strip(),
            changelog_body.strip(),
            contributors_section.strip(),
            full_changelog.strip(),
        )
        if part
    )
    marked_block = f"{START_MARKER}\n{inner_markdown}\n{END_MARKER}"

    output_path = (
        Path(args.output)
        if args.output
        else repo_root / "dist" / "RELEASE_NOTES.md"
    )
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(marked_block + "\n", encoding="utf-8")

    existing_body = str((release_info or {}).get("body") or "")
    has_clean_markers = False
    if START_MARKER in existing_body and END_MARKER in existing_body:
        end_pos = existing_body.find(END_MARKER) + len(END_MARKER)
        trailing = existing_body[end_pos:].strip()
        if not trailing or strip_autogenerated_notes_tail(trailing) == trailing:
            has_clean_markers = True

    should_apply = (
        not args.dry_run
        and not args.no_apply
        and (input_apply or (event_name == "release" and not has_clean_markers))
    )
    applied = False
    if should_apply:
        if not can_use_gh or target_tag == "HEAD":
            print(
                f"Cannot apply release notes to target {target_tag!r} without gh auth and a release tag.",
                file=sys.stderr,
            )
            return 1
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
