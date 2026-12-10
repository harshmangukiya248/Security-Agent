"""Tool-call policy enforced by SDK PreToolUse hooks (not just prompt text).

`evaluate()` is a pure function so every rule is unit-testable. The Bash rules are a
deny-list: defence in depth, NOT an OS sandbox. Real isolation needs a container/OS sandbox
(`sandbox: true` in crew.yaml on macOS/Linux/WSL).
"""

from __future__ import annotations

import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

FILE_WRITE_TOOLS = {"Write", "Edit", "MultiEdit", "NotebookEdit"}
FILE_READ_TOOLS = {"Read", "Glob", "Grep"}
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "[::1]"}

_SECRET_NAME = re.compile(
    r"(^|[\\/])(\.env(\.(?!example$|sample$|template$)[\w.-]+)?|id_rsa[\w.-]*|id_ed25519[\w.-]*|"
    r"credentials(\.json)?|\.npmrc|\.netrc|\.pypirc|[\w.-]+\.(pem|key|p12|pfx))$",
    re.IGNORECASE,
)
_SECRET_IN_COMMAND = re.compile(
    r"(^|[\s/\\\"'=:])(\.env(\.(?!example\b|sample\b|template\b)[\w-]+)?|id_rsa\w*|id_ed25519\w*|"
    r"\.aws[/\\]credentials|\.ssh[/\\]|\.npmrc|\.netrc|\.pypirc|[\w.-]+\.(pem|p12|pfx))(?=$|[\s\"'|;&>)])",
    re.IGNORECASE,
)

DEFAULT_BASH_DENY: list[tuple[str, str]] = [
    (r"\bgit\s+(push|remote|config|credential|fetch|pull|clone|checkout|switch|worktree|stash|"
     r"rebase|merge|reset|clean|commit|add|branch|tag|update-ref|filter-branch|gc|reflog)\b",
     "git history/remote operations are done by the orchestrator, not the agent"),
    (r"\b(sudo|su|runas)\b", "privilege escalation"),
    (r"\brm\s+(-[a-z]*\s+)*-[a-z]*r[a-z]*\s+(-[a-z]+\s+)*(/|~|\$home|\.\.|[a-z]:)", "recursive delete outside the worktree"),
    (r"\b(del|rd|rmdir)\s+/[sq]\b", "recursive delete"),
    (r"remove-item\b.*-recurse\b.*(\.\.|[a-z]:\\|~|\$env)", "recursive delete outside the worktree"),
    (r"\bformat\s+[a-z]:", "disk format"),
    (r"\|\s*(sh|bash|zsh|pwsh|powershell|iex)\b|\biex\b|invoke-expression", "piping into a shell"),
    (r"\b(npm|pnpm|yarn)\s+(publish|login|adduser|owner|token|config\s+set)\b", "registry credential/publish"),
    (r"\b(pip|twine)\s+(upload|config)\b", "registry credential/publish"),
    (r"\bgh\s+\w+", "GitHub CLI is not available to agents"),
    (r"\bdocker\s+(push|login)\b|\bkubectl\b|\bterraform\s+(apply|destroy)\b|\b(aws|gcloud|az)\s+\w+",
     "cloud/registry operation"),
    (r"\b(printenv|env)\b\s*($|\||>|;)|\bget-childitem\s+env:|\$env:|\bset\s*$|\bos\.environ\b.*print",
     "environment dump (could expose tracing/API keys)"),
    (r"\b(nc|ncat|netcat|telnet|ssh|scp|ftp|sftp)\b", "raw network tool"),
]


@dataclass
class ToolPolicy:
    """What one agent may do. `root` confines all file access."""

    root: Path
    writable_globs: list[str] | None = None  # None = anywhere under root; [] = read-only
    protected_paths: set[str] = field(default_factory=set)  # relative posix paths never writable
    allow_bash: bool = True
    bash_deny: list[tuple[str, str]] = field(default_factory=lambda: list(DEFAULT_BASH_DENY))
    deny_secret_reads: bool = True
    extra_read_roots: list[Path] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.root = Path(self.root).resolve()


def glob_to_regex(glob: str) -> re.Pattern[str]:
    """`**/` = any dirs (or none), `**` = anything, `*` = within one segment."""
    out, i = "", 0
    while i < len(glob):
        if glob.startswith("**/", i):
            out += "(?:.*/)?"
            i += 3
        elif glob.startswith("**", i):
            out += ".*"
            i += 2
        elif glob[i] == "*":
            out += "[^/]*"
            i += 1
        elif glob[i] == "?":
            out += "[^/]"
            i += 1
        else:
            out += re.escape(glob[i])
            i += 1
    return re.compile(f"^{out}$", re.IGNORECASE)


def matches_any(rel_posix: str, globs: list[str]) -> bool:
    return any(glob_to_regex(g).match(rel_posix) for g in globs)


def _resolve(policy: ToolPolicy, raw: str) -> Path:
    p = Path(raw)
    if not p.is_absolute():
        p = policy.root / p
    return p.resolve()


def _inside(path: Path, roots: list[Path]) -> bool:
    return any(path == r or r in path.parents for r in roots)


def _rel(policy: ToolPolicy, path: Path) -> str | None:
    try:
        return path.relative_to(policy.root).as_posix()
    except ValueError:
        return None


def _check_bash(policy: ToolPolicy, command: str) -> str | None:
    if not policy.allow_bash:
        return "Bash is not available to this agent"
    low = command.lower()
    for pattern, why in policy.bash_deny:
        if re.search(pattern, low):
            return f"command blocked: {why}"
    if policy.deny_secret_reads and _SECRET_IN_COMMAND.search(command):
        return "command blocked: touches a secret/credential file"
    if re.search(r"\b(curl|wget|invoke-webrequest|iwr|invoke-restmethod|irm)\b", low):
        urls = re.findall(r"https?://[^\s'\"<>|)]+", command, re.IGNORECASE)
        if not urls:
            return "command blocked: network fetch without an explicit local URL"
        for url in urls:
            host = (urlparse(url).hostname or "").lower()
            if host not in LOCAL_HOSTS:
                return f"command blocked: network access to non-local host '{host}'"
    return None


def evaluate(policy: ToolPolicy, tool_name: str, tool_input: dict[str, Any]) -> str | None:
    """Return a denial reason, or None when the call is allowed."""
    if tool_name == "Bash":
        return _check_bash(policy, str(tool_input.get("command", "")))

    if tool_name in FILE_WRITE_TOOLS:
        raw = tool_input.get("file_path") or tool_input.get("notebook_path") or ""
        if not raw:
            return "write without a path"
        target = _resolve(policy, str(raw))
        if not _inside(target, [policy.root]):
            return "write outside the worktree"
        if policy.writable_globs is not None and not policy.writable_globs:
            return "this agent is read-only"
        rel = _rel(policy, target) or ""
        if rel.startswith(".git/") or rel == ".git":
            return "writes to .git are not allowed"
        if rel in policy.protected_paths:
            return "this file is protected (owned by another agent)"
        if policy.writable_globs is not None and not matches_any(rel, policy.writable_globs):
            return f"writes limited to: {', '.join(policy.writable_globs[:6])}..."
        if policy.deny_secret_reads and _SECRET_NAME.search(rel):
            return "writing secret/credential files is not allowed"
        return None

    if tool_name in FILE_READ_TOOLS:
        raw = tool_input.get("file_path") or tool_input.get("path") or ""
        if raw:
            target = _resolve(policy, str(raw))
            if not _inside(target, [policy.root, *[r.resolve() for r in policy.extra_read_roots]]):
                return "read outside the worktree"
            if policy.deny_secret_reads and _SECRET_NAME.search(target.as_posix()):
                return "reading secret/credential files is not allowed"
        glob = str(tool_input.get("glob") or tool_input.get("pattern") or "")
        if tool_name == "Grep" and policy.deny_secret_reads and re.search(r"(^|[\\/*])\.env(?!\.example)", glob):
            return "searching secret files is not allowed"
        return None

    return None


HookFn = Callable[[dict[str, Any], str | None, Any], Awaitable[dict[str, Any]]]


def make_pre_tool_hook(policy: ToolPolicy, on_denied: Callable[[str, str], None] | None = None) -> HookFn:
    """Build a PreToolUse hook that denies calls that violate `policy`."""

    async def hook(input_data: dict[str, Any], tool_use_id: str | None, context: Any) -> dict[str, Any]:
        name = str(input_data.get("tool_name", ""))
        reason = evaluate(policy, name, dict(input_data.get("tool_input") or {}))
        if reason is None:
            return {}
        if on_denied:
            on_denied(name, reason)
        return {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": f"BuildCrew policy: {reason}",
            }
        }

    return hook


# Standard policies -----------------------------------------------------------------------

TEST_WRITABLE_GLOBS = [
    "**/tests/**", "**/test/**", "**/__tests__/**", "**/__mocks__/**", "**/e2e/**", "**/fixtures/**",
    "**/*.test.*", "**/*.spec.*", "**/test_*.py", "**/*_test.py", "**/conftest.py",
    "**/playwright.config.*", "**/vitest.config.*", "**/jest.config.*", "**/jest.setup.*",
    "**/vitest.setup.*", "**/pytest.ini", "**/.coveragerc", "docs/testing/**",
    "package.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock",
]


def dev_policy(root: Path, protected: set[str] | None = None) -> ToolPolicy:
    return ToolPolicy(root=root, writable_globs=None, protected_paths=protected or set())


def qa_policy(root: Path) -> ToolPolicy:
    return ToolPolicy(root=root, writable_globs=list(TEST_WRITABLE_GLOBS))


