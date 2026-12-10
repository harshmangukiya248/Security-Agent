"""Configuration hygiene: tracked env files, .gitignore, public-env secrets, headers, debug flags."""

from __future__ import annotations

import fnmatch
import re

from secscout.common import EXT_LANG, LineRule, apply_line_rules, make_finding
from secscout.context import ScanContext
from secscout.models import Finding
from secscout.modules.base import ModuleOutput
from secscout.profiler import WEB_FRAMEWORKS

MODULE = "config"
_EXAMPLE_SUFFIXES = (".example", ".sample", ".template", ".dist", ".defaults")
_SECRET_KEY_LINE = re.compile(
    r"(?i)^\s*(?:export\s+)?[A-Za-z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE|CREDENTIAL)[A-Za-z0-9_]*\s*="
)
PUBLIC_SECRET = re.compile(
    r"\b(?:NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC)_[A-Z0-9_]*"
    r"(?:SECRET|SERVICE_ROLE|PRIVATE_KEY|PASSWORD|PASSWD|ENCRYPTION|ACCESS_KEY)[A-Z0-9_]*"
)
_USE_CLIENT = re.compile(r"""^\s*["']use client["']\s*;?\s*$""", re.M)
_SERVICE_ROLE = re.compile(
    r"""(?i)service[_-]?role|createServiceClient|createAdminClient|supabaseAdmin|from\s+["'][^"']*supabase/(?:admin|service)"""
)
_HEADER_HINTS = re.compile(
    r"(?i)content-security-policy|helmet|strict-transport-security|talisman|secure_headers"
    r"|securitymiddleware|x-content-type-options"
)


def is_env_file(name: str) -> bool:
    n = name.lower()
    if n.endswith(_EXAMPLE_SUFFIXES):
        return False
    return n == ".env" or n.startswith(".env.") or n.endswith(".env")


def _gitignore_covers_env(text: str) -> bool:
    for raw in text.splitlines():
        pat = raw.strip()
        if not pat or pat.startswith(("#", "!")):
            continue
        pat = pat.lstrip("/")
        if pat.startswith("**/"):
            pat = pat[3:]
        if fnmatch.fnmatch(".env", pat):
            return True
    return False


_LINE_RULES = [
    LineRule("SEC-CFG-DEBUG-ENABLED", "Debug mode enabled in settings", "Medium",
             re.compile(r"^\s*DEBUG\s*=\s*True\b"), frozenset({"py"}), "CWE-489",
             "A05:2021 Security Misconfiguration", "Read DEBUG from the environment; default False."),
    LineRule("SEC-CFG-ALLOWED-HOSTS", "ALLOWED_HOSTS accepts every host", "Medium",
             re.compile(r"""ALLOWED_HOSTS\s*=\s*\[\s*["']\*["']"""), frozenset({"py"}), "CWE-1188",
             "A05:2021 Security Misconfiguration", "List the real host names."),
    LineRule("SEC-CFG-COOKIE-FLAGS", "Session cookie missing a protective flag", "Medium",
             re.compile(r"(?i)\b(?:httponly|SESSION_COOKIE_SECURE|SESSION_COOKIE_HTTPONLY|secure)\b\s*[:=]\s*(?:false|False)"),
             None, "CWE-614", "A05:2021 Security Misconfiguration",
             "Set Secure, HttpOnly and SameSite on session cookies."),
]  # fmt: skip


def run(ctx: ScanContext) -> ModuleOutput:
    findings: list[Finding] = []
    env_files = [f for f in ctx.files if is_env_file(f.name)]
    example_env = [f for f in ctx.files if f.name.lower().startswith(".env") and f not in env_files]

    for sf in env_files:
        tracked = ctx.tracked is not None and sf.rel in ctx.tracked
        if ctx.tracked is not None and not tracked:
            continue  # exists on disk but git does not track it: that is the safe setup
        n_secret = sum(1 for ln in ctx.text(sf).splitlines() if _SECRET_KEY_LINE.match(ln))
        findings.append(make_finding(
            module=MODULE, rule_id="SEC-CFG-ENV-TRACKED", severity="High" if tracked else "Medium",
            title="Environment file is committed to git" if tracked else "Environment file present (git status unknown)",
            path=sf.rel,
            description="Env files usually hold secrets and must not be version-controlled."
            if tracked else "Not a git repository, so it cannot be verified that this file stays out of version control.",
            evidence=f"{sf.rel}: {n_secret} variable(s) with secret-like names (values not shown)",
            remediation="Remove it from git (git rm --cached), add it to .gitignore, rotate its secrets, commit a .env.example instead.",
            status="confirmed" if tracked else "suspected", confidence="high" if tracked else "medium",
            cwe="CWE-540", owasp="A05:2021 Security Misconfiguration",
            discriminator=sf.rel,
        ))  # fmt: skip

    if env_files or example_env:
        gi = next((f for f in ctx.files if f.rel == ".gitignore"), None)
        if gi is None or not _gitignore_covers_env(ctx.text(gi)):
            findings.append(make_finding(
                module=MODULE, rule_id="SEC-CFG-GITIGNORE-ENV", severity="Medium",
                title=".gitignore does not exclude .env files" if gi else "No .gitignore file",
                path=".gitignore",
                description="Without an ignore rule, a local .env can be committed by accident.",
                evidence=".gitignore missing" if gi is None else "no pattern matches .env",
                remediation="Add `.env` and `.env.*` (keeping `!.env.example`) to .gitignore.",
                cwe="CWE-540", owasp="A05:2021 Security Misconfiguration", confidence="high",
                discriminator="gitignore-env",
            ))  # fmt: skip

    # Secret-named variables exposed through a public prefix, and service-role clients in the browser.
    seen_public: set[tuple[str, str]] = set()
    code_text_seen_headers = False
    for sf in ctx.files:
        is_code = sf.suffix in EXT_LANG
        env_like = sf.name.lower().startswith(".env") or sf.suffix in (".yml", ".yaml", ".json", ".toml")
        if is_code or env_like:
            text = ctx.text(sf)
            for i, line in enumerate(text.splitlines(), 1):
                for m in PUBLIC_SECRET.finditer(line):
                    key = (sf.rel, m.group(0))
                    if key in seen_public:
                        continue
                    seen_public.add(key)
                    example = sf.name.lower().endswith(_EXAMPLE_SUFFIXES)
                    findings.append(make_finding(
                        module=MODULE, rule_id="SEC-CFG-NEXT-PUBLIC-SECRET",
                        severity="Medium" if example else "High",
                        title=f"Secret-named variable exposed to the browser ({m.group(0)})",
                        path=sf.rel, line=i, evidence=line.strip()[:200],
                        description="Variables with a public prefix are bundled into client JavaScript.",
                        remediation="Rename without the public prefix and read it only on the server.",
                        cwe="CWE-200", owasp="A02:2021 Cryptographic Failures",
                        confidence="high", status="confirmed", discriminator=m.group(0),
                    ))  # fmt: skip
        if is_code and sf.suffix in (".ts", ".tsx", ".js", ".jsx", ".mjs"):
            text = ctx.text(sf)
            head = "\n".join(text.splitlines()[:12])
            if _USE_CLIENT.search(head):
                m2 = _SERVICE_ROLE.search(text)
                if m2:
                    line_no = text.count("\n", 0, m2.start()) + 1
                    findings.append(make_finding(
                        module=MODULE, rule_id="SEC-CFG-CLIENT-SERVICE-ROLE", severity="Critical",
                        title="Service-role / admin client referenced from a client component",
                        path=sf.rel, line=line_no,
                        evidence=text.splitlines()[line_no - 1].strip()[:200],
                        description="A 'use client' file is shipped to the browser; a service-role key there bypasses row-level security for every visitor.",
                        remediation="Move privileged calls to a server action or route handler and keep the key server-only.",
                        status="confirmed", confidence="high", cwe="CWE-200",
                        owasp="A01:2021 Broken Access Control", discriminator="client-service-role",
                    ))  # fmt: skip
        if is_code or sf.suffix in (".yml", ".yaml", ".toml", ".conf"):
            if not code_text_seen_headers and _HEADER_HINTS.search(ctx.text(sf)):
                code_text_seen_headers = True
        if sf.suffix == ".py" or sf.suffix in (".js", ".ts"):
            findings.extend(apply_line_rules(MODULE, sf, ctx.text(sf), _LINE_RULES))

    web = set(ctx.profile.frameworks) & WEB_FRAMEWORKS
    if web and not code_text_seen_headers:
        findings.append(make_finding(
            module=MODULE, rule_id="SEC-CFG-HEADERS-MISSING", severity="Low",
            title="No security-header configuration found for a web application",
            path="(project)", description=f"Detected web framework(s) {sorted(web)} but no CSP, HSTS or header middleware.",
            evidence="no Content-Security-Policy / helmet / HSTS configuration in source",
            remediation="Add security-header middleware (helmet, Talisman, Next.js headers()).",
            owasp="A05:2021 Security Misconfiguration", confidence="low",
            discriminator="headers-missing",
        ))  # fmt: skip
    return ModuleOutput(findings=findings)
