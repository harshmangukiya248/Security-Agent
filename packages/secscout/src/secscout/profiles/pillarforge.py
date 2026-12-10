"""PillarForge profile (static-only): Supabase RLS, SECURITY DEFINER, route auth, key handling."""

from __future__ import annotations

import re

from secscout.common import make_finding
from secscout.context import ScanContext
from secscout.models import Finding, ProjectProfile
from secscout.modules.base import ModuleOutput

NAME = "pillarforge"
_SCHEMA = r'(?:(?:public|"public")\.)?'
_CREATE_TABLE = re.compile(rf'create\s+table\s+(?:if\s+not\s+exists\s+)?{_SCHEMA}"?(\w+)"?(?![\w."])', re.I)
_ENABLE_RLS = re.compile(
    rf'alter\s+table\s+(?:only\s+)?(?:if\s+exists\s+)?{_SCHEMA}"?(\w+)"?(?![\w."])\s+enable\s+row\s+level\s+security', re.I
)
_POLICY = re.compile(
    rf'create\s+policy\s+(?:if\s+not\s+exists\s+)?(?:"[^"]+"|\w+)\s+on\s+{_SCHEMA}"?(\w+)"?(?![\w."])', re.I
)
_FUNCTION = re.compile(r"create\s+(?:or\s+replace\s+)?function\s+([\w.\"]+)\s*\(", re.I)
_DOLLAR = re.compile(r"\$(\w*)\$")
_ROUTE = re.compile(r"(?:^|/)app/api/.+/route\.(?:ts|tsx|js)$")
_VERB = re.compile(r"export\s+(?:async\s+)?(?:function|const)\s+(?:GET|POST|PUT|PATCH|DELETE)\b")
_GUARD = re.compile(
    r"resolveAuthContext|assertPermission|requireAuth|requireUser|getProjectContext|auth\.getUser|\bgetUser\s*\("
    r"|getSession\s*\(|authenticateTracingKey|verifyTracingKey|tracing/auth|validateTracingKey|x-setup-token"
    r"|withAuth|currentUser|checkAuth|authorize\w*\(|constructEvent|verifyWebhook|CRON_SECRET|timingSafeEqual"
)
_DB_USE = re.compile(r"createServiceClient|createAdminClient|supabase|\.from\(")
_OPEN_SEGMENTS = {"health", "ping", "status", "auth", "public"}
_PF_PUBLIC_SECRET = re.compile(
    r"\bNEXT_PUBLIC_[A-Z0-9_]*(?:ENCRYPTION|SERVICE_ROLE|TRACING|VAULT|JWT_SECRET|OKTA[A-Z_]*SECRET)[A-Z0-9_]*"
)
_ADMIN_IMPORT = re.compile(
    r"""from\s+["'](?:@/)?(?:lib|utils)/supabase/(?:admin|service)["']|createServiceClient|createAdminClient"""
)
_USE_CLIENT = re.compile(r"""^\s*["']use client["']\s*;?\s*$""", re.M)
_TRACE_KEY = re.compile(r"""\.eq\(\s*["']trace_key["']|\btrace_key\s+(?:text|varchar)|projects?\.trace_key""", re.I)


def _strip_sql(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", lambda m: "\n" * m.group(0).count("\n"), text, flags=re.S)
    return re.sub(r"--[^\n]*", "", text)


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def check_rls(ctx: ScanContext) -> list[Finding]:
    created: dict[str, tuple[str, int]] = {}
    rls: set[str] = set()
    policies: set[str] = set()
    for sf in ctx.files:
        if not (sf.rel.startswith("supabase/migrations/") and sf.suffix == ".sql"):
            continue
        sql = _strip_sql(ctx.text(sf))
        for m in _CREATE_TABLE.finditer(sql):
            created.setdefault(m.group(1).lower(), (sf.rel, _line_of(sql, m.start())))
        rls.update(m.group(1).lower() for m in _ENABLE_RLS.finditer(sql))
        policies.update(m.group(1).lower() for m in _POLICY.finditer(sql))
    out: list[Finding] = []
    for table, (rel, line) in sorted(created.items()):
        if table not in rls:
            out.append(make_finding(
                module=f"profile:{NAME}", rule_id="SEC-PF-RLS-DISABLED", severity="High",
                title=f"Table public.{table} has no row level security", path=rel, line=line,
                evidence=f"create table {table} ... (no ALTER TABLE ... ENABLE ROW LEVEL SECURITY found)",
                description="Tables in the exposed schema are readable through the API unless RLS is enabled.",
                remediation=f"alter table public.{table} enable row level security; then add least-privilege policies.",
                cwe="CWE-862", owasp="A01:2021 Broken Access Control", status="confirmed", confidence="medium",
                discriminator=f"rls-disabled|{table}",
            ))  # fmt: skip
        elif table not in policies:
            out.append(make_finding(
                module=f"profile:{NAME}", rule_id="SEC-PF-RLS-NO-POLICY", severity="Medium",
                title=f"Table public.{table} has RLS enabled but no policy", path=rel, line=line,
                evidence=f"{table}: RLS on, 0 policies in migrations",
                description="With no policy, only the service role can access the table; confirm that is intended.",
                remediation="Add explicit policies for each role that needs access, or document service-only access.",
                cwe="CWE-862", owasp="A01:2021 Broken Access Control",
                discriminator=f"rls-no-policy|{table}",
            ))  # fmt: skip
    return out


def check_definer(ctx: ScanContext) -> list[Finding]:
    out: list[Finding] = []
    for sf in ctx.files:
        if not (sf.rel.startswith("supabase/migrations/") and sf.suffix == ".sql"):
            continue
        sql = _strip_sql(ctx.text(sf))
        for m in _FUNCTION.finditer(sql):
            open_tag = _DOLLAR.search(sql, m.end())
            if not open_tag:
                continue
            header = sql[m.start() : open_tag.start()]
            close = sql.find(open_tag.group(0), open_tag.end())
            tail_end = sql.find(";", close if close != -1 else open_tag.end())
            tail = sql[close + len(open_tag.group(0)) : tail_end] if close != -1 and tail_end != -1 else ""
            attrs = (header + " " + tail).lower()
            if re.search(r"security\s+definer", attrs) and not re.search(r"set\s+search_path", attrs):
                name = m.group(1).strip('"')
                out.append(make_finding(
                    module=f"profile:{NAME}", rule_id="SEC-PF-DEFINER-SEARCH-PATH", severity="High",
                    title=f"SECURITY DEFINER function {name} does not pin search_path", path=sf.rel,
                    line=_line_of(sql, m.start()), evidence=" ".join(header.split())[:200],
                    description="A definer function runs with its owner's rights; without a fixed search_path a caller can shadow objects it uses.",
                    remediation="Add `set search_path = ''` (or a fixed schema list) to the function and schema-qualify references.",
                    cwe="CWE-427", owasp="A01:2021 Broken Access Control", status="confirmed", confidence="high",
                    discriminator=f"definer|{name}",
                ))  # fmt: skip
    return out


def _public_secret_finding(rel: str, text: str) -> Finding | None:
    for i, line in enumerate(text.splitlines(), 1):
        m = _PF_PUBLIC_SECRET.search(line)
        if m:
            return make_finding(
                module=f"profile:{NAME}", rule_id="SEC-PF-NEXT-PUBLIC-SECRET", severity="High",
                title=f"Secret-like name exposed through NEXT_PUBLIC ({m.group(0)})", path=rel, line=i,
                evidence=line.strip()[:200], remediation="Drop the NEXT_PUBLIC_ prefix and read it server-side.",
                cwe="CWE-200", owasp="A02:2021 Cryptographic Failures", status="confirmed",
                discriminator=m.group(0),
            )  # fmt: skip
    return None


def check_code(ctx: ScanContext) -> list[Finding]:
    out: list[Finding] = []
    for sf in ctx.files:
        n = sf.suffix
        if sf.name.lower().startswith(".env"):
            found = _public_secret_finding(sf.rel, ctx.text(sf))
            if found:
                out.append(found)
            continue
        if n in (".ts", ".tsx", ".js", ".jsx", ".mjs"):
            text = ctx.text(sf)
            head = "\n".join(text.splitlines()[:12])
            if _USE_CLIENT.search(head):
                m = _ADMIN_IMPORT.search(text)
                if m:
                    ln = _line_of(text, m.start())
                    out.append(make_finding(
                        module=f"profile:{NAME}", rule_id="SEC-PF-SERVICE-ROLE-CLIENT", severity="Critical",
                        title="Service-role/admin Supabase client used in a client component", path=sf.rel, line=ln,
                        evidence=text.splitlines()[ln - 1].strip()[:200],
                        description="lib/supabase/admin and service bypass RLS and must never be bundled for the browser.",
                        remediation="Call it from a server action or route handler only.", cwe="CWE-200",
                        owasp="A01:2021 Broken Access Control", status="confirmed", confidence="high",
                        discriminator="client-service-role",
                    ))  # fmt: skip
            found = _public_secret_finding(sf.rel, text)
            if found:
                out.append(found)
            if _TRACE_KEY.search(text) and "tracing" in sf.rel.lower():
                m3 = _TRACE_KEY.search(text)
                assert m3
                out.append(make_finding(
                    module=f"profile:{NAME}", rule_id="SEC-PF-TRACE-KEY-PLAINTEXT", severity="Medium",
                    title="Plaintext project trace_key fallback in use", path=sf.rel, line=_line_of(text, m3.start()),
                    evidence=text.splitlines()[_line_of(text, m3.start()) - 1].strip()[:200],
                    description="A plaintext key column is compared directly; hashed subscription_keys should be the only path.",
                    remediation="Migrate to hashed tracing keys and remove the legacy fallback.", cwe="CWE-256",
                    owasp="A02:2021 Cryptographic Failures",
                ))  # fmt: skip
            if _ROUTE.search(sf.rel) and _VERB.search(text):
                segs = set(sf.rel.lower().split("/"))
                if segs & _OPEN_SEGMENTS or _GUARD.search(text):
                    continue
                touches_db = bool(_DB_USE.search(text))
                out.append(make_finding(
                    module=f"profile:{NAME}", rule_id="SEC-PF-ROUTE-NO-AUTH",
                    severity="High" if touches_db else "Medium",
                    title="API route handler has no recognisable authentication guard", path=sf.rel,
                    evidence="exports an HTTP handler; no auth/permission helper referenced in the file",
                    description="If auth happens in a shared helper this is a false positive; otherwise the endpoint is open.",
                    remediation="Call resolveAuthContext/assertPermission (or the tracing-key check) at the top of each handler.",
                    cwe="CWE-306", owasp="A01:2021 Broken Access Control", confidence="low",
                    discriminator="route-no-auth",
                ))  # fmt: skip
        elif n == ".sql" and sf.rel.startswith("supabase/migrations/"):
            sql = _strip_sql(ctx.text(sf))
            m4 = re.search(r"\btrace_key\s+(?:text|varchar)", sql, re.I)
            if m4:
                out.append(make_finding(
                    module=f"profile:{NAME}", rule_id="SEC-PF-TRACE-KEY-PLAINTEXT", severity="Medium",
                    title="Plaintext trace_key column", path=sf.rel, line=_line_of(sql, m4.start()),
                    evidence=m4.group(0), remediation="Store only key hashes; drop the plaintext column.",
                    cwe="CWE-256", owasp="A02:2021 Cryptographic Failures", discriminator="trace-key-column",
                ))  # fmt: skip
    return out


class PillarForgeProfile:
    name = NAME

    def detect(self, profile: ProjectProfile, ctx: ScanContext) -> bool:
        has_migrations = any(f.rel.startswith("supabase/migrations/") for f in ctx.files)
        pkg = next(iter(ctx.by_name("package.json")), None)
        named = bool(pkg and re.search(r'"name"\s*:\s*"pillarforge"', ctx.text(pkg)))
        return named or (has_migrations and "next" in profile.frameworks)

    def check(self, ctx: ScanContext) -> ModuleOutput:
        return ModuleOutput(findings=check_rls(ctx) + check_definer(ctx) + check_code(ctx))


PROFILE = PillarForgeProfile()
