from __future__ import annotations

import time

from secscout.models import Finding
from secscout.redact import mask_secret, redact_text

# Secret-shaped values are assembled at runtime so no such literal exists in the repo.
AWS = "AK" + "IA" + "QWERTY12" + "ASDFGH34"
GH = "gh" + "p_" + "Zk3Qp9Xw2LmN7vB4tR8yD1fG6hJ5sA0cEuIo"
ANT = "sk-" + "ant-" + "api03-" + "Zk3Qp9Xw2LmN7vB4tR8yD1fG6hJ5"
OAI = "sk-" + "Zk3Qp9Xw2LmN7vB4tR8yD1fG6hJ5sA0c"
TK = "tk_" + "live_" + "0123456789abcdef0123456789abcdef0123456789abcdef"
SLACK = "xo" + "xb-" + "1234567890-abcdefghij"
JWT = "ey" + "J" + "hbGciOiJIUzI1NiJ9" + "." + "ey" + "J" + "zdWIiOiIxMjM0NTY3ODkwIn0" + "." + "abcDEF123456ghiJKL"
PEM = "-----BEGIN RSA PRIVATE" + " KEY-----\nMIIEabc\n-----END RSA PRIVATE" + " KEY-----"
PW = "hunter2" + "hunter2" + "xyz"


def test_known_token_shapes_are_masked():
    for secret in (AWS, GH, ANT, OAI, TK, SLACK, JWT):
        out = redact_text(f"value: {secret} end")
        assert secret not in out, secret
        assert "*" in out
        # the hidden middle must not be recoverable
        assert secret[8:-4] not in out


def test_pem_and_bearer_and_assignment():
    assert "MIIEabc" not in redact_text(f"key:\n{PEM}\nafter")
    assert "[REDACTED PRIVATE KEY]" in redact_text(PEM)
    bearer = "Authorization: Bearer " + "abcdefghijklmnop1234567890XYZ"
    assert "abcdefghijklmnop1234567890XYZ" not in redact_text(bearer)
    for text in (f"password={PW}", f'"api_key": "{PW}"', f"DB_PASSWORD = '{PW}'", f"client_secret: {PW}"):
        out = redact_text(text)
        assert PW not in out, text
        assert PW[6:-3] not in out


def test_idempotent():
    text = "\n".join([AWS, GH, ANT, TK, JWT, PEM, f"password={PW}", "Bearer " + "abcdefghijklmnop1234567890"])
    once = redact_text(text)
    assert redact_text(once) == once
    short = "password=abcd"
    assert redact_text(redact_text(short)) == redact_text(short)


def test_placeholders_and_normal_text_untouched():
    for text in (
        "password = os.environ['X']",
        "token: ${TOKEN}",
        "api_key=<your-key>",
        "tokens_in=500 max_tokens: 4096",
        "just an ordinary sentence about tokens and passwords",
        "",
    ):
        assert redact_text(text) == text


def test_mask_secret_rules():
    assert mask_secret("short") == "*****"
    assert mask_secret("") == ""
    long = "abcdefghijklmnopqrstuvwxyz"
    masked = mask_secret(long)
    assert masked.startswith("abcd") and masked.endswith("yz") and len(masked) == len(long)
    assert set(masked[4:-2]) == {"*"}


def test_finding_always_redacts_text_fields():
    f = Finding(
        module="t", rule_id="R", severity="High", title=f"found {AWS}", description=f"x {GH}",
        evidence=f"password={PW}", remediation=f"rotate {TK}", reproduction=f"curl -H 'Bearer {OAI}'",
    )  # fmt: skip
    blob = f.model_dump_json()
    for secret in (AWS, GH, PW, TK, OAI):
        assert secret not in blob


def test_redaction_is_fast():
    text = ("lorem ipsum dolor sit amet token_count=12 " * 4000) + AWS
    start = time.perf_counter()
    out = redact_text(text)
    assert time.perf_counter() - start < 2.0
    assert AWS not in out
