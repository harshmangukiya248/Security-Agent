from __future__ import annotations

import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import secscout
from secscout import cli
from secscout.modules import dynamic
from secscout.scope import ScopeViolation, check_scope


def make_handler(mode: str):
    class Handler(BaseHTTPRequestHandler):
        hits: list[str] = []

        def version_string(self) -> str:
            return "x"

        def log_message(self, *args, **kwargs) -> None:
            pass

        def _respond(self, status: int, body: bytes, ctype: str = "text/html") -> None:
            Handler.hits.append(f"{self.command} {self.path}")
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            origin = self.headers.get("Origin")
            if mode == "insecure":
                if origin:
                    self.send_header("Access-Control-Allow-Origin", origin)
                    self.send_header("Access-Control-Allow-Credentials", "true")
                self.send_header("Set-Cookie", "sid=abc123; Path=/")
                self.send_header("X-Powered-By", "Express 4.1")
            else:
                self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            if self.path == "/.env" and mode == "insecure":
                self._respond(200, b"SECRET_KEY=abc\nDB_URL=x\n", "text/plain")
            elif self.path == "/.git/HEAD" and mode == "insecure":
                self._respond(200, b"ref: refs/heads/main\n", "text/plain")
            elif self.path in ("/.env", "/.git/HEAD"):
                self._respond(404, b"nope")
            else:
                self._respond(200, b"<html>hello</html>")

        def do_OPTIONS(self) -> None:
            self._respond(204, b"")

        def do_POST(self) -> None:  # must never be called by the scanner
            self._respond(200, b"post")

    return Handler


@pytest.fixture
def serve(monkeypatch):
    monkeypatch.setattr(dynamic, "MIN_INTERVAL", 0)
    servers = []

    def start(mode: str):
        handler = make_handler(mode)
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        return f"http://127.0.0.1:{server.server_address[1]}/", handler

    yield start
    for s in servers:
        s.shutdown()
        s.server_close()


def test_insecure_server_findings(serve, samples):
    url, handler = serve("insecure")
    report = secscout.scan(samples["clean"], url=url, online=False)
    rules = {f.rule_id for f in report.findings if f.module == "dynamic"}
    assert {
        "SEC-DYN-HEADER-CSP", "SEC-DYN-HEADER-XCTO", "SEC-DYN-HEADER-REFERRER", "SEC-DYN-HEADER-XFO",
        "SEC-DYN-COOKIE-FLAGS", "SEC-DYN-CORS-REFLECT", "SEC-DYN-EXPOSED-FILE", "SEC-DYN-INFO-LEAK",
    } <= rules
    cors = next(f for f in report.findings if f.rule_id == "SEC-DYN-CORS-REFLECT")
    assert cors.severity == "High" and cors.status == "confirmed"
    assert report.exit_code == 1


def test_only_get_and_options_and_request_budget(serve, samples):
    url, handler = serve("insecure")
    secscout.scan(samples["clean"], url=url, online=False)
    methods = {h.split()[0] for h in handler.hits}
    assert methods <= {"GET", "OPTIONS"}
    assert len(handler.hits) <= dynamic.MAX_REQUESTS


def test_hardened_server_is_quiet(serve, samples):
    url, _ = serve("hardened")
    report = secscout.scan(samples["clean"], url=url, online=False)
    assert [f.rule_id for f in report.findings if f.module == "dynamic"] == []
    assert report.exit_code == 0


def test_scope_guard_refuses_non_allowlisted_host(samples):
    with pytest.raises(ScopeViolation) as err:
        secscout.scan(samples["clean"], url="http://example.com/", online=False)
    assert "example.com" in str(err.value) and "allow-list" in str(err.value)
    with pytest.raises(ScopeViolation):
        secscout.scan(samples["clean"], url="http://10.0.0.5:8080", online=False)
    with pytest.raises(ScopeViolation):
        check_scope("ftp://localhost/x")
    with pytest.raises(ScopeViolation):
        check_scope("http://user:pw@localhost/")  # embedded credentials are refused
    assert check_scope("http://localhost:3000").hostname == "localhost"
    assert check_scope("http://[::1]:8080/").hostname == "::1"
    assert check_scope("http://staging.example.test/", ["*.example.test"]).hostname == "staging.example.test"


def test_cli_refuses_out_of_scope_url(samples, capsys):
    code = cli.main(["scan", str(samples["clean"]), "--url", "http://example.com", "--offline"])
    assert code == 2
    assert "scope violation" in capsys.readouterr().err


def test_unreachable_target_is_incomplete_not_clean(samples):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    report = secscout.scan(samples["clean"], url=f"http://127.0.0.1:{port}/", online=False)
    dyn = next(m for m in report.modules if m.module == "dynamic")
    assert dyn.errored and "unreachable" in (dyn.error or "")
    assert report.incomplete and report.exit_code == 2


def test_no_url_means_dynamic_skipped(clean_report):
    dyn = next(m for m in clean_report.modules if m.module == "dynamic")
    assert not dyn.ran and not dyn.errored and "opt-in" in dyn.skipped_reason
