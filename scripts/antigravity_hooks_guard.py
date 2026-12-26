#!/usr/bin/env python3
"""
Deterministic Antigravity PreToolUse guardrail script (cross-platform Python).

Mirrors the hard blocks in `.claude/settings.json` for Google Antigravity's `.agents/hooks.json`
and adds an optional lock-mode anti-reward-hacking gate driven by `.eval-lock.json`.

Exit codes:
  0 : Allowed
  2 : Hard-blocked by deterministic guardrail
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path, PurePosixPath

BLOCKED_COMMAND_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "destructive_git_force_push",
        re.compile(r"\bgit\s+push\b[^\n]*(\s--force(\s|$)|\s--force-with-lease\b|\s-f(\s|$))", re.IGNORECASE),
    ),
    (
        "bypass_git_hooks",
        re.compile(r"\bgit\s+commit\b[^\n]*(\s--no-verify(\s|$)|\s-n(\s|$))", re.IGNORECASE),
    ),
    (
        "secret_file_read",
        re.compile(
            r"\b(cat|type|head|tail|more|less|sed|awk|grep|rg|printenv|echo)\b[^\n]*"
            r"(\.env(\.[a-z0-9_.-]+)?\b|secrets/|credentials\.json|\.(pem|key)\b"
            r"|~/\.(aws|ssh|kube)/|~/\.docker/config\.json)",
            re.IGNORECASE,
        ),
    ),
)

PROTECTED_GUARDRAIL_PREFIXES: tuple[str, ...] = (
    ".agent/",
    ".agents/",
    ".claude/settings.json",
    ".gitleaks.toml",
    ".semgrep/",
    ".pre-commit-config.yaml",
    ".pre-commit-hooks.yaml",
    "scripts/verify_dependencies.py",
    "scripts/sync_agent_rules.py",
    "scripts/antigravity_hooks_guard.py",
)

SECRET_PATH_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(^|/)\.env(\..+)?$", re.IGNORECASE),
    re.compile(r"(^|/)secrets/", re.IGNORECASE),
    re.compile(r"\.(pem|key)$", re.IGNORECASE),
    re.compile(r"(^|/)credentials\.json$", re.IGNORECASE),
)


def _normalize_rel_path(raw_path: str, root: Path) -> str:
    candidate = raw_path.strip().strip('"').strip("'").replace("\\", "/")
    if not candidate:
        return ""
    p = Path(candidate)
    if p.is_absolute():
        try:
            rel = p.resolve().relative_to(root.resolve())
            return rel.as_posix()
        except ValueError:
            return PurePosixPath(candidate).as_posix()
    # Strip leading "./"
    while candidate.startswith("./"):
        candidate = candidate[2:]
    return PurePosixPath(candidate).as_posix()


def _extract_target_paths(raw_input: str) -> list[str]:
    """Extract file path(s) from Antigravity JSON TOOL_INPUT or plain path text."""
    stripped = raw_input.strip()
    if not stripped:
        return []
    if stripped.startswith("{"):
        try:
            payload = json.loads(stripped)
        except json.JSONDecodeError:
            payload = None
        if isinstance(payload, dict):
            paths: list[str] = []
            for key in ("TargetFile", "AbsolutePath", "path", "file_path", "target_file"):
                val = payload.get(key)
                if isinstance(val, str) and val.strip():
                    paths.append(val.strip())
            if paths:
                return paths
    return [stripped]


def _load_eval_lock_paths(root: Path) -> tuple[str, ...]:
    lock_file = root / ".eval-lock.json"
    if not lock_file.is_file():
        return ()
    try:
        data = json.loads(lock_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        # Fail closed if an eval lock file exists but is corrupted/unreadable.
        return ("tests/", "policies/", "manifests/")
    locked = data.get("locked_paths") if isinstance(data, dict) else None
    if not isinstance(locked, list):
        return ("tests/", "policies/", "manifests/")
    return tuple(str(p).replace("\\", "/").lstrip("./") for p in locked if isinstance(p, str) and p.strip())


def _matches_prefix(rel_path: str, prefix: str) -> bool:
    if prefix.endswith("/"):
        return rel_path.startswith(prefix) or rel_path == prefix.rstrip("/")
    return rel_path == prefix or rel_path.startswith(prefix + "/")


def check_command(raw_input: str) -> tuple[bool, str | None]:
    for rule_name, pattern in BLOCKED_COMMAND_PATTERNS:
        if pattern.search(raw_input):
            return (False, f"BLOCKED by .agents/hooks.json ({rule_name}): forbidden shell command.")
    return (True, None)


def check_edit(
    raw_input: str,
    root: Path,
    *,
    protect_guardrails: bool = False,
) -> tuple[bool, str | None]:
    locked_paths = _load_eval_lock_paths(root)
    for target in _extract_target_paths(raw_input):
        rel = _normalize_rel_path(target, root)
        if not rel:
            continue
        for secret_re in SECRET_PATH_PATTERNS:
            if secret_re.search(rel):
                return (False, f"BLOCKED by .agents/hooks.json (secret_path): refusing edit to {rel!r}.")
        for locked in locked_paths:
            if _matches_prefix(rel, locked):
                return (
                    False,
                    f"BLOCKED by .agents/hooks.json (eval_lock): {rel!r} is locked by .eval-lock.json "
                    "(anti-reward-hacking rule).",
                )
        if protect_guardrails:
            for guarded in PROTECTED_GUARDRAIL_PREFIXES:
                if _matches_prefix(rel, guarded):
                    return (
                        False,
                        f"BLOCKED by .agents/hooks.json (protected_guardrail): refusing automated edit to {rel!r}.",
                    )
    return (True, None)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Deterministic Antigravity PreToolUse guardrail.")
    parser.add_argument("--mode", choices=("command", "edit"), required=True)
    parser.add_argument("--root", type=Path, default=Path("."))
    parser.add_argument(
        "--protect-guardrails",
        action="store_true",
        help="Also hard-block edits to guardrail/hook/rule files in edit mode.",
    )
    parser.add_argument("--input", dest="raw_input", default=None, help="Explicit tool input (defaults to TOOL_INPUT).")
    args = parser.parse_args(argv)

    raw = args.raw_input if args.raw_input is not None else os.environ.get("TOOL_INPUT", "")
    if not raw and not sys.stdin.isatty():
        raw = sys.stdin.read()

    if args.mode == "command":
        allowed, reason = check_command(raw)
    else:
        allowed, reason = check_edit(raw, args.root, protect_guardrails=args.protect_guardrails)

    if not allowed:
        print(reason, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
