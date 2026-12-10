from __future__ import annotations

from pathlib import Path

import pytest

import secscout
from secscout.testing_fixtures import build_clean_sample, build_vuln_sample


@pytest.fixture(scope="session")
def samples(tmp_path_factory: pytest.TempPathFactory) -> dict:
    base = tmp_path_factory.mktemp("samples")
    expected = build_vuln_sample(base / "vuln")
    build_clean_sample(base / "clean")
    return {"vuln": base / "vuln", "clean": base / "clean", "expected": expected}


@pytest.fixture(scope="session")
def vuln_report(samples: dict) -> secscout.ScanReport:
    return secscout.scan(samples["vuln"], online=False)


@pytest.fixture(scope="session")
def clean_report(samples: dict) -> secscout.ScanReport:
    return secscout.scan(samples["clean"], online=False)


def write_tree(root: Path, files: dict[str, str]) -> Path:
    for rel, body in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8", newline="\n")
    return root
