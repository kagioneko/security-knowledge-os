"""The SBOM names the project at the version it is released as."""

from __future__ import annotations

import json
import tomllib
from pathlib import Path

import app

ROOT = Path(__file__).resolve().parents[2]


def test_tracked_sbom_and_package_carry_the_pyproject_version() -> None:
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    version = pyproject["project"]["version"]
    sbom = json.loads((ROOT / "sbom.json").read_text(encoding="utf-8"))
    component = sbom["metadata"]["component"]
    assert component["version"] == version
    assert component["purl"] == f"pkg:pypi/security-knowledge-os@{version}"
    assert app.__version__ == version
