"""Dynamic checks against an explicitly allowed host: headers, cookies, CORS, TLS, exposed files.

Safety: only GET and OPTIONS, at most MAX_REQUESTS requests, rate limited, redirects are never
followed, and the host must pass `check_scope` (the engine checks it before anything runs).
"""

from __future__ import annotations

import http.client
import re
import ssl
import time
from urllib.parse import urlsplit

from secscout.common import make_finding
from secscout.context import ScanContext
from secscout.models import Finding
from secscout.modules.base import ModuleOutput
from secscout.redact import redact_text
from secscout.scope import check_scope

MODULE = "dynamic"
MAX_REQUESTS = 10
MIN_INTERVAL = 0.25  # seconds between requests (tests set this to 0)
EVIL_ORIGIN = "https://secscout-probe.invalid"
USER_AGENT = "secscout/0.1 (+security scan; GET/OPTIONS only)"

Response = tuple[int, list[tuple[str, str]], bytes]


class _Client:
    def __init__(self, base: str) -> None:
        self.parts = urlsplit(base)
        self.requests = 0
        self.tls_version: str | None = None
        self.cert_error: str | None = None
        self._last = 0.0

    def _conn(self, verify: bool) -> http.client.HTTPConnection:
        host, port = self.parts.hostname or "", self.parts.port
        if self.parts.scheme == "https":
            ctx = ssl.create_default_context()
            if not verify:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.check_hostname = False
                ctx.verify_mode = ssl.VerifyMode(0)
            return http.client.HTTPSConnection(host, port, timeout=8, context=ctx)
        return http.client.HTTPConnection(host, port, timeout=8)

    def request(self, method: str, path: str, headers: dict[str, str] | None = None) -> Response:
        if self.requests >= MAX_REQUESTS:
            raise RuntimeError("dynamic request budget exhausted")
        wait = MIN_INTERVAL - (time.monotonic() - self._last)
        if wait > 0:
            time.sleep(wait)
        self.requests += 1
        hdrs = {"User-Agent": USER_AGENT, "Accept": "*/*", **(headers or {})}
        verify = True
        for _ in range(2):
            conn = self._conn(verify)
            try:
                conn.request(method, path, headers=hdrs)
                resp = conn.getresponse()
                body = resp.read(2048)
                sock = getattr(conn, "sock", None)
                if sock is not None and hasattr(sock, "version") and self.tls_version is None:
                    self.tls_version = sock.version()
                self._last = time.monotonic()
                return resp.status, resp.getheaders(), body
            except ssl.SSLCertVerificationError as exc:
                self.cert_error = str(exc.verify_message or exc)
                verify = False
            finally:
                conn.close()
        raise RuntimeError("TLS handshake failed")


def _hdr(headers: list[tuple[str, str]], name: str) -> list[str]:
    return [v for k, v in headers if k.lower() == name]


def _f(rule: str, sev: str, title: str, target: str, evidence: str, fix: str, *, cwe: str | None = None,
       owasp: str = "A05:2021 Security Misconfiguration", status: str = "confirmed",
       repro: str | None = None) -> Finding:  # fmt: skip
    return make_finding(
        module=MODULE, rule_id=rule, severity=sev, title=title, path=target,  # type: ignore[arg-type]
        evidence=evidence[:240], remediation=fix, status=status,  # type: ignore[arg-type]
        confidence="high", cwe=cwe, owasp=owasp, reproduction=repro,
        discriminator=f"{rule}|{title}",
    )


def probe(url: str) -> list[Finding]:
    parts = urlsplit(url)
    path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    origin = f"{parts.scheme}://{parts.netloc}"
    target = origin + (parts.path or "/")
    https = parts.scheme == "https"
    client = _Client(url)
    out: list[Finding] = []
    curl = f"curl -sI -H 'Origin: {EVIL_ORIGIN}' {target}"
    try:
        status, headers, _ = client.request("GET", path, {"Origin": EVIL_ORIGIN})
    except (OSError, RuntimeError, http.client.HTTPException) as exc:
        raise RuntimeError(f"target unreachable: {type(exc).__name__}: {exc}") from exc
    lower = {k.lower() for k, _ in headers}

    checks = [
        ("SEC-DYN-HEADER-CSP", "Medium", "content-security-policy", "Content-Security-Policy header missing"),
        ("SEC-DYN-HEADER-XCTO", "Low", "x-content-type-options", "X-Content-Type-Options header missing"),
        ("SEC-DYN-HEADER-REFERRER", "Low", "referrer-policy", "Referrer-Policy header missing"),
    ]
    if https:
        checks.append(("SEC-DYN-HEADER-HSTS", "Medium", "strict-transport-security", "Strict-Transport-Security header missing"))
    for rule, sev, header, title in checks:
        if header not in lower:
            out.append(_f(rule, sev, title, target, f"{header}: <absent> (HTTP {status})",
                          f"Send the {header} header on every response.", repro=curl))  # fmt: skip
    csp = " ".join(_hdr(headers, "content-security-policy")).lower()
    if "x-frame-options" not in lower and "frame-ancestors" not in csp:
        out.append(_f("SEC-DYN-HEADER-XFO", "Low", "Clickjacking protection missing", target,
                      "no X-Frame-Options and no CSP frame-ancestors",
                      "Add X-Frame-Options: DENY or CSP frame-ancestors 'none'.", cwe="CWE-1021", repro=curl))  # fmt: skip
    leak = [v for k, v in headers if k.lower() in ("x-powered-by",)] + [
        v for v in _hdr(headers, "server") if re.search(r"\d+\.\d+", v)
    ]
    if leak:
        out.append(_f("SEC-DYN-INFO-LEAK", "Low", "Technology and version disclosed in headers", target,
                      "; ".join(leak), "Remove or genericize Server / X-Powered-By.", cwe="CWE-200", repro=curl))  # fmt: skip

    for cookie in _hdr(headers, "set-cookie"):
        low = cookie.lower()
        missing = [
            flag for flag, present in (
                ("HttpOnly", "httponly" in low),
                ("Secure", "secure" in low or not https),
                ("SameSite", "samesite" in low),
            ) if not present
        ]  # fmt: skip
        if missing:
            out.append(_f("SEC-DYN-COOKIE-FLAGS", "Medium", f"Cookie missing {', '.join(missing)}", target,
                          redact_text(cookie.split(";", 1)[0].split("=", 1)[0] + "=*** ; flags missing: " + ",".join(missing)),
                          "Set HttpOnly, Secure and SameSite on session cookies.", cwe="CWE-614",
                          owasp="A05:2021 Security Misconfiguration", repro=curl))  # fmt: skip

    def cors(hdrs: list[tuple[str, str]], via: str) -> None:
        acao = (_hdr(hdrs, "access-control-allow-origin") or [""])[0]
        creds = (_hdr(hdrs, "access-control-allow-credentials") or [""])[0].lower() == "true"
        if acao == EVIL_ORIGIN:
            out.append(_f("SEC-DYN-CORS-REFLECT", "High" if creds else "Medium",
                          "CORS reflects an arbitrary Origin" + (" with credentials" if creds else ""),
                          target, f"Origin: {EVIL_ORIGIN} -> Access-Control-Allow-Origin: {acao} ({via})",
                          "Validate Origin against an allow-list; never reflect it.", cwe="CWE-942", repro=curl))  # fmt: skip
        elif acao == "*":
            out.append(_f("SEC-DYN-CORS-WILDCARD", "Medium", "CORS allows every origin", target,
                          f"Access-Control-Allow-Origin: * ({via})",
                          "Restrict to specific origins.", cwe="CWE-942", repro=curl))  # fmt: skip

    cors(headers, "GET")
    try:
        _, opt_headers, _ = client.request(
            "OPTIONS", path, {"Origin": EVIL_ORIGIN, "Access-Control-Request-Method": "GET"}
        )
        if not any(f.rule_id.startswith("SEC-DYN-CORS") for f in out):
            cors(opt_headers, "OPTIONS preflight")
    except (OSError, RuntimeError, http.client.HTTPException):
        pass

    for probe_path, signature, label in (("/.env", re.compile(rb"(?m)^[A-Z][A-Z0-9_]{2,}="), ".env"),
                                          ("/.git/HEAD", re.compile(rb"^ref:\s"), ".git/HEAD")):  # fmt: skip
        try:
            st, hd, body = client.request("GET", probe_path)
        except (OSError, RuntimeError, http.client.HTTPException):
            continue
        ctype = (_hdr(hd, "content-type") or [""])[0].lower()
        if st == 200 and "html" not in ctype and signature.search(body):
            out.append(_f("SEC-DYN-EXPOSED-FILE", "High", f"{label} is publicly readable", origin + probe_path,
                          f"HTTP 200 with {label} content", "Block dotfiles at the web server and rotate anything exposed.",
                          cwe="CWE-538", owasp="A05:2021 Security Misconfiguration",
                          repro=f"curl -s {origin}{probe_path}"))  # fmt: skip

    if https:
        local = (parts.hostname or "") in ("localhost", "127.0.0.1", "::1") or (parts.hostname or "").endswith(".localhost")
        if client.cert_error:
            out.append(_f("SEC-DYN-TLS-CERT", "Low" if local else "Medium", "TLS certificate failed verification",
                          target, client.cert_error, "Serve a certificate issued by a trusted CA for this host.",
                          cwe="CWE-295", owasp="A02:2021 Cryptographic Failures"))  # fmt: skip
        if client.tls_version in ("TLSv1", "TLSv1.1", "SSLv3"):
            out.append(_f("SEC-DYN-TLS-VERSION", "Medium", f"Weak TLS version negotiated ({client.tls_version})",
                          target, f"negotiated {client.tls_version}", "Require TLS 1.2 or newer.",
                          cwe="CWE-326", owasp="A02:2021 Cryptographic Failures"))  # fmt: skip
    return out


def run(ctx: ScanContext) -> ModuleOutput:
    if not ctx.url:
        return ModuleOutput(skipped_reason="no --url given: dynamic checks are opt-in")
    check_scope(ctx.url, ctx.allow_hosts)  # defence in depth; the engine already checked
    findings = probe(ctx.url)
    return ModuleOutput(
        findings=findings,
        notes=[f"probed {ctx.url.split('?')[0]} with GET/OPTIONS only (max {MAX_REQUESTS} requests)"],
    )
