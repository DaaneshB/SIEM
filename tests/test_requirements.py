"""requirements.txt must cover every dependency the pyproject files declare.

requirements.txt is the one-file install for the whole workspace. It is
hand-written, so the risk is drift: a dependency added to a pyproject.toml
and never added here, which leaves the one-file install quietly broken. This
test makes that drift a failure.

IPS/ and CLI_lab/ are separate repositories checked out beside this one. In a
clone of this repository alone they are absent and their checks skip.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

tomllib = pytest.importorskip("tomllib")  # Python 3.11+; 3.10 skips

ROOT = Path(__file__).resolve().parents[1]

# Requirement names are compared normalised (PEP 503), so `PyYAML` and
# `pyyaml` are the same package.
_NAME = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")


def _normalise(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _names(specs) -> set[str]:
    out = set()
    for spec in specs:
        m = _NAME.match(spec)
        if m:
            out.add(_normalise(m.group(1)))
    return out


def _requirements() -> set[str]:
    lines = (ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines()
    return _names(line.split("#", 1)[0] for line in lines
                  if line.strip() and not line.lstrip().startswith(("#", "-")))


def _declared(pyproject: Path) -> set[str]:
    project = tomllib.loads(pyproject.read_text(encoding="utf-8"))["project"]
    specs = list(project.get("dependencies", []))
    for extra in project.get("optional-dependencies", {}).values():
        specs.extend(extra)
    return _names(specs)


@pytest.mark.parametrize("project", [".", "IPS", "CLI_lab"])
def test_requirements_cover_every_declared_dependency(project):
    pyproject = ROOT / project / "pyproject.toml"
    if not pyproject.exists():
        pytest.skip(f"{project}/ is not checked out beside this repository")
    missing = _declared(pyproject) - _requirements()
    assert not missing, (
        f"{project}/pyproject.toml declares {sorted(missing)}, which "
        "requirements.txt does not install; add them there"
    )


def test_requirements_file_parses_into_known_names():
    # Guards the parser above: if it silently returned nothing, the coverage
    # test would pass for the wrong reason.
    assert {"flask", "pyyaml", "scapy", "pyahocorasick", "pytest"} <= _requirements()
