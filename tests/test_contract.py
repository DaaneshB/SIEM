"""The three repositories agree on what an attack is.

rules/ here is compiled into a file that is checked in to each sensor, and
labctl's attack payloads are written against those rules. Nothing in any one
repository can see when the others have moved on: a stale copy still loads,
still passes its own suite, and quietly detects less.

These tests need `IPS/` and `CLI_lab/` checked out inside this repository, as
they are in the workspace. Without them they skip, except where
SOC_REQUIRE_SENSORS is set, as it is in CI: there a skip would be a false pass.
The IPS is asked, not copied, so `ipsd` has to be built as well.

If one fails after a rule was edited, recompile for the sensor it names:

    soc-sigma compile --target ips    --out IPS/Configurations/rules.json
    soc-sigma compile --target labctl --out CLI_lab/labctl/generated_signatures.py

An attack that still names the old rule or pattern is changed by hand, in
CLI_lab/labctl/attacks.py.
"""
from __future__ import annotations

import importlib
import json
import os
import subprocess
import sys
from pathlib import Path
from urllib.parse import quote, quote_plus

import pytest

pytest.importorskip("yaml")

from soc_core import taxonomy
from soc_core.detect.compile.ips_json import render_ips_json
from soc_core.detect.compile.labctl_py import render_labctl_py
from soc_core.detect.sigma import load_rules
from soc_core.mappers import labctl as siem_labctl

ROOT = Path(__file__).resolve().parents[1]
IPS_RULES = ROOT / "IPS" / "Configurations" / "rules.json"
SIGNATURES = ROOT / "CLI_lab" / "labctl" / "generated_signatures.py"


def _need(path: Path) -> Path:
    if not path.exists():
        missing = f"{path.relative_to(ROOT).as_posix()} is not here"
        if os.environ.get("SOC_REQUIRE_SENSORS"):
            pytest.fail(missing)
        pytest.skip(missing)
    return path


def _sensor_module(checkout: str, name: str):
    """Import from a sensor's checkout, which is not a package of ours."""
    root = str(ROOT / checkout)
    sys.path.insert(0, root)
    try:
        module = importlib.import_module(name)
    finally:
        sys.path.remove(root)
    assert Path(module.__file__).is_relative_to(root), f"{name} came from {module.__file__}"
    return module


def _line(path: str, agent: str = "-", referer: str = "-") -> str:
    return (f'192.0.2.1 - - [01/Jan/2026:00:00:00 +0530] "GET {path} HTTP/1.1" '
            f'200 1 "{referer}" "{agent}"')


def _ipsd() -> Path:
    """The IPS itself, from its checkout or wherever IPSD_BIN says."""
    built = ROOT / "IPS" / "ipsd" / "target" / "release" / ("ipsd.exe" if os.name == "nt" else "ipsd")
    path = Path(os.environ.get("IPSD_BIN") or built)
    if not path.exists():
        missing = f"{path} is not built (cargo build --release, in IPS/ipsd)"
        if os.environ.get("SOC_REQUIRE_SENSORS"):
            pytest.fail(missing)
        pytest.skip(missing)
    return path


@pytest.fixture(scope="module")
def ips_rules(attacks) -> dict[str, list[dict]]:
    """What the IPS says about each labctl attack: its label -> the rules that
    fire, with the rules the IPS ships."""
    _need(IPS_RULES)
    ask = "".join(json.dumps({"payload": p.wire(), "port": 80}) + "\n" for p in attacks.PAYLOADS)
    clean = {k: v for k, v in os.environ.items() if not k.startswith(("IPS_", "SOC_"))}
    answer = subprocess.run([str(_ipsd()), "match", "--rules", str(IPS_RULES)], input=ask,
                            env=clean, capture_output=True, text=True, encoding="utf-8")
    assert answer.returncode == 0, answer.stderr
    found = [json.loads(line) for line in answer.stdout.splitlines()]
    assert len(found) == len(attacks.PAYLOADS)
    return {p.label: rules for p, rules in zip(attacks.PAYLOADS, found)}


@pytest.fixture(scope="module")
def attacks():
    _need(SIGNATURES)
    return _sensor_module("CLI_lab", "labctl.attacks")


@pytest.fixture(scope="module")
def telemetry():
    _need(SIGNATURES)
    return _sensor_module("CLI_lab", "labctl.telemetry")


def test_the_ips_ships_what_the_rules_compile_to():
    assert _need(IPS_RULES).read_text(encoding="utf-8") == render_ips_json(load_rules())[0]


def test_labctl_ships_what_the_rules_compile_to():
    assert _need(SIGNATURES).read_text(encoding="utf-8") == render_labctl_py(load_rules())[0]


def test_every_attack_trips_the_ips_rule_it_was_written_for(attacks, ips_rules):
    assert attacks.PAYLOADS
    for payload in attacks.PAYLOADS:
        assert (payload.expects_rule, payload.expects_pattern) in {
            (rule["name"], rule["pattern"]) for rule in ips_rules[payload.label]}, payload.label


def test_both_sensors_put_an_attack_in_the_same_class(attacks, ips_rules, telemetry):
    """What lets the SIEM join the two sensors' events for one request."""
    in_url = [p for p in attacks.PAYLOADS if p.body is None]
    assert in_url
    for payload in in_url:  # an access log does not hold a request body
        label = telemetry.classify(telemetry.parse_line(_line(payload.path)))
        assert label, f"{payload.label}: labctl sees nothing"
        assert taxonomy.classify_labctl_label(label).uid in {
            taxonomy.classify_ips_rule(rule["name"]).uid for rule in ips_rules[payload.label]}, payload.label


def test_labctl_and_the_siem_read_a_request_the_same_way(telemetry):
    """Each has its own parser and matcher, so that labctl can run without the
    SIEM. This keeps them in step for the rules labctl ships. Not covered:
    the SIEM ignores case in the two regex rules and does not decode the
    request for them; labctl does the opposite."""
    shipped = _sensor_module("CLI_lab", "labctl.generated_signatures")
    lines = [line for sample in ("access.log", "benign.log") for line in
             (ROOT / "samples" / sample).read_text(encoding="utf-8").splitlines()]
    needles = [n for _, group in shipped.SIGNATURES for n in group]
    lines += [_line("/?q=" + form(n.upper())) for n in needles for form in (quote, quote_plus)]
    lines += [_line("/", agent=n.replace("\\", r"\\").replace('"', r'\"')) for n in needles]
    lines += [_line("/", referer=quote(n)) for n in needles]
    lines += [_line("/?page=http://192.0.2.9/x"), _line("/?key=AKIA" + "0" * 16)]
    lines += [_line("/?template=http://cdn.example.com/evil.phtml")]
    lines += [_line("/", agent=f"x {ua.upper()}/1.0") for ua in shipped.SCANNER_UAS]
    assert len(needles) > 50 and shipped.SCANNER_UAS

    for line in lines:
        request = siem_labctl.parse_line(line)
        assert request and request == telemetry.parse_line(line)
        siem, labctl = (taxonomy.classify_labctl_label(reader.classify(request))
                        for reader in (siem_labctl, telemetry))
        assert siem == labctl, line
