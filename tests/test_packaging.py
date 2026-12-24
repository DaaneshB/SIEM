"""Packaging: the things that rot without anyone noticing.

Three failure modes, all of them silent, all of them discovered the slow way
in this project already:

  * **The version in the metadata and the version in the code disagree.**
    `soc-core` reported `0.1.0` for 22 commits because no test had an opinion
    about it. The number is now written in exactly one place; these tests
    check that `pyproject.toml` still reads it from there and that a built
    wheel's metadata agrees with the module.
  * **The wheel is missing a file the dashboard needs.** This has happened:
    `dashboard/static/*` does not cross a directory separator, so the
    vendored Chart.js and the built React bundle were not packaged, and a
    `pip install` served a dashboard that fell back to the legacy page and
    then 404'd its own chart library. `tests/test_dashboard.py` checks the
    *glob* against the source tree; this file checks the *wheel*, which is
    a different artefact and the one that ships. Both are worth having: the
    glob test fails fast and explains why, and this one would catch a
    build-backend change the glob test cannot see.
  * **A declared console script does not import.** An entry point is a
    string in a config file. Nothing validates it until a user types the
    command, and the user who types it is the one who finds out.

The wheel builds here are real builds, which makes them the slowest tests in
the suite (a few seconds each) and the only ones that need `build` and a
modern `setuptools`. They skip, loudly, where those are absent rather than
passing vacuously.
"""
from __future__ import annotations

import importlib
import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
PYPROJECT = ROOT / "pyproject.toml"

try:                                  # 3.11+
    import tomllib
except ModuleNotFoundError:           # pragma: no cover - 3.10
    try:
        import tomli as tomllib        # the same library, pre-stdlib name
    except ModuleNotFoundError:
        tomllib = None


def _pyproject() -> dict:
    if tomllib is None:
        # Only reachable on 3.10 without `tomli`. Skipped rather than
        # hand-parsed: a regex that reads TOML approximately is how a test
        # starts asserting something other than what it says.
        pytest.skip("Python 3.10 and no `tomli`; the wheel-metadata test "
                    "still covers version agreement")
    return tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))


# --------------------------------------------------------------------------
# The version has one home
# --------------------------------------------------------------------------

def test_the_two_names_for_the_version_are_the_same_object():
    """`soc_core.__version__` is re-exported, not a second literal."""
    import soc_core
    from soc_core import version as version_module

    assert soc_core.__version__ == version_module.__version__
    assert version_module.__version__, "version.py defines an empty version"


def test_version_py_is_the_only_place_the_number_is_written():
    """A second literal is how `0.1.0` survived four weeks of work.

    Checks the two files that are allowed to mention a version at all: the
    module that defines it, and `pyproject.toml`, which must *read* it rather
    than repeat it.
    """
    from soc_core import version as version_module

    number = version_module.__version__

    config = _pyproject()
    project = config["project"]

    assert "version" not in project, (
        f"pyproject.toml sets a static version; it must declare "
        f"dynamic = ['version'] and read {number!r} from soc_core/version.py "
        f"instead, or the two will diverge the next time one is bumped")
    assert "version" in project.get("dynamic", []), (
        "pyproject.toml declares neither a static nor a dynamic version")

    attr = config["tool"]["setuptools"]["dynamic"]["version"]["attr"]
    assert attr == "soc_core.version.__version__", (
        f"the dynamic version reads {attr!r}; it must read "
        f"soc_core.version.__version__, which is where the number lives")

    # And the literal really is in version.py, not imported into it from
    # somewhere a reader would not look.
    source = (ROOT / "soc_core" / "version.py").read_text(encoding="utf-8")
    assert re.search(rf'^__version__ = "{re.escape(number)}"$', source, re.M), (
        "version.py does not contain a plain `__version__ = \"...\"` "
        "assignment; setuptools reads this attribute statically and a "
        "computed value can break the build in a way the code does not show")


def test_the_version_is_a_pre_1_0_release_number():
    """Not a style check -- a check that the documented promise still holds.

    `version.py` and CHANGELOG.md both state that this project makes no
    compatibility promise, which is only true while the major number is 0.
    Crossing to 1.0.0 means the three conditions recorded there have been
    met; this test failing is the reminder to go and say so in the
    changelog rather than an obstacle.
    """
    from soc_core import version as version_module

    major, minor, patch = version_module.__version__.split(".")[:3]
    assert major == "0", (
        "the version has crossed 1.0.0. That is a promise about the store "
        "schema, the ingest protocol and the dashboard routes -- update "
        "soc_core/version.py and CHANGELOG.md to say what is now stable, "
        "then change this test.")
    assert minor.isdigit() and patch.isdigit()


# --------------------------------------------------------------------------
# Every declared console script imports
# --------------------------------------------------------------------------

def _console_scripts() -> dict[str, str]:
    return dict(_pyproject()["project"].get("scripts", {}))


def test_there_are_console_scripts_to_check():
    """Guards the three tests below against passing on an empty dict."""
    assert _console_scripts(), "pyproject.toml declares no console scripts"


def test_every_declared_console_script_resolves():
    """`module:function` must import and be callable.

    An entry point is an unvalidated string until a user types the command.
    `soc-dashboard` is the one that matters most here: it points at
    `soc_core.dashboard.app:main`, which needs Flask, so this also catches a
    `[project.scripts]` entry whose dependency is in an extra nobody
    installed.
    """
    for name, target in _console_scripts().items():
        module_name, _, attribute = target.partition(":")
        assert attribute, f"{name} = {target!r} names no callable"
        try:
            module = importlib.import_module(module_name)
        except ImportError as exc:          # pragma: no cover - failure path
            pytest.fail(
                f"console script {name!r} points at {target!r} and "
                f"{module_name} does not import: {exc}")
        func = getattr(module, attribute, None)
        assert func is not None, (
            f"console script {name!r} points at {target!r}; {module_name} "
            f"has no attribute {attribute!r}")
        assert callable(func), f"{target} is not callable"


def test_the_cli_entry_points_report_a_version(monkeypatch):
    """`--version` exists, exits 0, and prints the one real number.

    Run through the parser rather than a subprocess: the point is that the
    flag reports the same literal the metadata carries, and a subprocess
    would additionally depend on the package being installed in the
    interpreter running the tests.
    """
    from soc_core import version as version_module
    from soc_core.detect.cli import build_parser as detect_parser
    from soc_core.ingest.cli import build_parser as ingest_parser

    for label, build in (("soc-ingest", ingest_parser), ("soc-sigma", detect_parser)):
        parser = build()
        with pytest.raises(SystemExit) as exit_info:
            parser.parse_args(["--version"])
        assert exit_info.value.code == 0, f"{label} --version exited non-zero"

        # argparse's "version" action writes to stdout and exits; capture it
        # by asking the action for its text instead of plumbing capsys
        # through, which keeps this independent of pytest's capture mode.
        actions = [a for a in parser._actions if a.dest == "version"]
        assert actions, f"{label} declares no --version flag"
        assert version_module.__version__ in (actions[0].version or ""), (
            f"{label} --version does not report "
            f"{version_module.__version__!r}; it reports "
            f"{actions[0].version!r}, which is a second place the number is "
            f"written")


# --------------------------------------------------------------------------
# The built wheel
# --------------------------------------------------------------------------

#: Files the dashboard cannot serve a working page without, as they appear
#: inside the wheel. `index.html` is the legacy single-file page and
#: `vendor/chart.umd.js` is the chart library it loads; a wheel with the
#: first and not the second renders every panel blank, which is exactly what
#: shipped before the package-data glob was widened.
REQUIRED_IN_WHEEL = (
    "soc_core/dashboard/static/index.html",
    "soc_core/dashboard/static/vendor/chart.umd.js",
    "soc_core/store/schema.sql",
)


@pytest.fixture(scope="module")
def built_wheel(tmp_path_factory) -> zipfile.ZipFile:
    """Build a wheel from this checkout and hand back the archive.

    `--no-isolation`, so this uses the installed setuptools instead of
    downloading a build environment: the test suite must not need the
    network. Module-scoped because it takes seconds, not milliseconds.
    """
    pytest.importorskip(
        "build", reason="`pip install build` to check what the wheel contains")
    setuptools = pytest.importorskip("setuptools")
    major = int(setuptools.__version__.split(".")[0])
    if major < 68:
        pytest.skip(
            f"setuptools {setuptools.__version__} is older than the >=68 this "
            f"project's build-system requires; a dynamic version is read "
            f"differently or not at all on older versions")

    out = tmp_path_factory.mktemp("wheel")

    # What the build is about to create in the source tree, and what was
    # already there. Only the former is this test's to delete: a developer
    # with an editable install has a `soc_core.egg-info` that pip wrote and
    # that `importlib.metadata` reads, and a test that removes it breaks the
    # environment it was run in.
    byproducts = [ROOT / "build", ROOT / "soc_core.egg-info"]
    ours = [path for path in byproducts if not path.exists()]

    result = subprocess.run(
        [sys.executable, "-m", "build", "--wheel", "--no-isolation",
         "--outdir", str(out), str(ROOT)],
        capture_output=True, text=True)
    if result.returncode != 0:
        pytest.fail(
            "the package does not build a wheel from this checkout:\n"
            f"{result.stdout[-4000:]}\n{result.stderr[-4000:]}")

    # `python -m build` writes an egg-info and a build/ directory into the
    # source tree. Remove the ones this run created and leave any that were
    # already there (see above).
    for leftover in ours:
        shutil.rmtree(leftover, ignore_errors=True)

    wheels = sorted(out.glob("*.whl"))
    assert len(wheels) == 1, f"expected one wheel, got {[w.name for w in wheels]}"
    with zipfile.ZipFile(wheels[0]) as archive:
        yield archive


def _metadata(archive: zipfile.ZipFile) -> dict[str, str]:
    name = next(n for n in archive.namelist() if n.endswith(".dist-info/METADATA"))
    fields: dict[str, str] = {}
    for line in archive.read(name).decode("utf-8").splitlines():
        if not line.strip():
            break                       # headers end at the first blank line
        key, _, value = line.partition(":")
        fields.setdefault(key.strip(), value.strip())
    return fields


def test_the_wheel_metadata_version_matches_the_code(built_wheel):
    """The one that makes the single source of truth true.

    Everything else about the version is a convention; this is the check that
    the thing `pip install` reads and the thing `--version` prints came from
    the same literal.
    """
    from soc_core import version as version_module

    metadata = _metadata(built_wheel)
    assert metadata["Version"] == version_module.__version__, (
        f"the wheel says {metadata['Version']} and soc_core/version.py says "
        f"{version_module.__version__} -- the dynamic version in "
        f"pyproject.toml is not reading the module")
    assert metadata["Name"] == "soc-core"


def test_the_wheel_contains_the_static_files_the_dashboard_needs(built_wheel):
    """Not the package-data glob -- the archive.

    `tests/test_dashboard.py` asserts the glob in `pyproject.toml` expands
    across directory separators. This asserts the files are actually in the
    artefact, which is a different thing: a change of build backend, an
    exclude rule, or a MANIFEST could satisfy one and not the other.
    """
    names = set(built_wheel.namelist())
    missing = [path for path in REQUIRED_IN_WHEEL if path not in names]
    assert not missing, (
        f"the wheel is missing {missing}. A `pip install` of this would "
        f"serve a dashboard whose assets 404 -- which is what shipped before "
        f"the package-data glob was widened to cross directory separators.")

    # Every static file in the tree, or none of this is load-bearing: the
    # earlier bug packaged index.html and nothing below it.
    source_static = ROOT / "soc_core" / "dashboard" / "static"
    on_disk = {
        f"soc_core/{path.relative_to(ROOT / 'soc_core').as_posix()}"
        for path in source_static.rglob("*") if path.is_file()
    }
    not_packaged = sorted(on_disk - names)
    assert not not_packaged, (
        f"{len(not_packaged)} static file(s) exist in the source tree and "
        f"not in the wheel, starting with {not_packaged[:5]}")


def test_the_wheel_declares_the_console_scripts(built_wheel):
    """The entry points survive the build, under the names they are declared.

    `soc-ingest` is a hyphen in `pyproject.toml` and a hyphen on the command
    line; the module path underneath it is not. A rename on either side that
    does not reach the other is invisible until someone types the command.
    """
    name = next(n for n in built_wheel.namelist()
                if n.endswith(".dist-info/entry_points.txt"))
    text = built_wheel.read(name).decode("utf-8")
    for script, target in _console_scripts().items():
        assert f"{script} = {target}" in text, (
            f"{script} = {target} is declared in pyproject.toml and absent "
            f"from the wheel's entry_points.txt:\n{text}")


def test_the_wheel_carries_nothing_it_should_not(built_wheel):
    """Tests, samples and the event store are not part of the package.

    `samples/*.log` are fixtures, a `.db` is captured traffic, and `tests/`
    is not a runtime dependency of anything. The packages-find include is
    `soc_core*`, so this should hold by construction -- which is the reason
    to assert it, because a later `include` edit would be the kind of change
    that looks harmless.
    """
    offenders = [
        name for name in built_wheel.namelist()
        if name.startswith(("tests/", "samples/", "socd/", "dashboard-ui/"))
        or name.endswith((".db", ".db-wal", ".db-shm"))
    ]
    assert not offenders, f"the wheel contains {offenders}"


# --------------------------------------------------------------------------
# The container build context
# --------------------------------------------------------------------------

def test_every_path_the_dockerfile_copies_exists():
    """A COPY of a path that is not there fails the build, late and opaquely.

    Statically checkable, and worth checking statically here because the
    image has not been built -- no Docker daemon was available where it was
    written, which is recorded in CHANGELOG.md rather than papered over.
    This test is not a substitute for `docker build`; it removes the dullest
    reason one would fail.
    """
    dockerfile = ROOT / "Dockerfile"
    if not dockerfile.exists():
        pytest.skip("no Dockerfile")

    copied: list[str] = []
    for raw in dockerfile.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line.upper().startswith("COPY "):
            continue
        parts = line.split()[1:]
        if any(part.startswith("--from=") for part in parts):
            continue                     # produced by an earlier stage
        sources = [p for p in parts[:-1] if not p.startswith("--")]
        copied.extend(sources)

    assert copied, "no COPY instructions found -- has the Dockerfile changed shape?"
    missing = [src for src in copied if not (ROOT / src.rstrip("/")).exists()]
    assert not missing, (
        f"the Dockerfile copies {missing}, which do not exist in the "
        f"repository root")


def test_the_dockerignore_does_not_exclude_what_the_dockerfile_copies():
    """The two files have to agree, and nothing else makes them.

    `.dockerignore` here is a whitelist (`*` then re-includes), which is the
    safe direction -- and it means a new COPY in the Dockerfile silently
    copies nothing unless this file was edited too. Docker reports that as a
    missing path at build time; this reports it now.
    """
    dockerfile = ROOT / "Dockerfile"
    ignore = ROOT / ".dockerignore"
    if not (dockerfile.exists() and ignore.exists()):
        pytest.skip("no Dockerfile or no .dockerignore")

    reincluded = {
        line.strip().lstrip("!").rstrip("/")
        for line in ignore.read_text(encoding="utf-8").splitlines()
        if line.strip().startswith("!")
    }

    for raw in dockerfile.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line.upper().startswith("COPY ") or "--from=" in line:
            continue
        for source in [p for p in line.split()[1:-1] if not p.startswith("--")]:
            top = source.rstrip("/").split("/")[0]
            assert top in reincluded, (
                f"the Dockerfile copies {source!r} but .dockerignore never "
                f"re-includes {top!r}; the build context will not contain it")


def test_the_healthcheck_probes_an_endpoint_that_exists():
    """The port and path in the HEALTHCHECK against the app's own values.

    A healthcheck pointed at a path that 404s or a port nothing listens on
    marks a working container unhealthy, and compose will then refuse to
    start whatever depends on it. Both halves are read from
    `soc_core.dashboard.app` rather than retyped.
    """
    dockerfile = ROOT / "Dockerfile"
    if not dockerfile.exists():
        pytest.skip("no Dockerfile")
    text = dockerfile.read_text(encoding="utf-8")

    healthcheck = re.search(r"^HEALTHCHECK(.|\n)*?(?=^[A-Z]{3,}\s)", text, re.M)
    assert healthcheck, "the Dockerfile declares no HEALTHCHECK"
    body = healthcheck.group(0)

    flask = pytest.importorskip("flask", reason="the dashboard needs Flask")
    assert flask                      # silences an unused-name warning
    from soc_core.dashboard import app as dashboard

    rules = {rule.rule for rule in dashboard.app.url_map.iter_rules()}
    probed = re.search(r"http://127\.0\.0\.1:(\d+)(/\w+)", body)
    assert probed, f"cannot find a probed URL in the HEALTHCHECK:\n{body}"
    port, path = int(probed.group(1)), probed.group(2)

    assert path in rules, (
        f"the healthcheck probes {path}, which the dashboard does not serve. "
        f"It serves {sorted(r for r in rules if not r.startswith('/api'))}")
    assert path in dashboard.UNAUTHENTICATED_PATHS, (
        f"the healthcheck probes {path}, which requires a credential. A "
        f"liveness probe that needs a token is one the engine cannot make.")
    assert port == dashboard.PORT, (
        f"the healthcheck probes port {port} and the dashboard's default is "
        f"{dashboard.PORT}")


def test_the_compose_file_binds_published_ports_to_loopback():
    """Both services, every published port.

    This project's worst finding to date was a default that published
    deliberately vulnerable services to the whole network, because
    `-p 8080:80` binds 0.0.0.0. The collector's port ingests
    attacker-controlled payloads from unauthenticated senders and the
    dashboard displays them; neither is something a compose default should
    be allowed to put on a routable address.
    """
    compose = ROOT / "docker-compose.yml"
    if not compose.exists():
        pytest.skip("no docker-compose.yml")

    published = re.findall(r'^\s*-\s*"([^"]+:\d+)"\s*$',
                           compose.read_text(encoding="utf-8"), re.M)
    assert published, "no published ports found in docker-compose.yml"
    for mapping in published:
        assert mapping.startswith(("127.0.0.1:", "[::1]:")), (
            f"{mapping!r} publishes to every interface. Bind it to "
            f"127.0.0.1, or say in a comment why this one is different.")


def test_the_compose_file_does_not_bake_a_version_number():
    """A version in an image tag here is a second place to forget to bump.

    `soc-platform:dev` is fine; `soc-platform:0.4.0` is a literal that goes
    stale the moment the package version moves, and nothing in the compose
    file can notice.

    Only this project's own image: a third-party one (the caddy proxy) should
    be pinned to a version, and has no other home for the number.
    """
    compose = ROOT / "docker-compose.yml"
    if not compose.exists():
        pytest.skip("no docker-compose.yml")

    body = "\n".join(
        line for line in compose.read_text(encoding="utf-8").splitlines()
        if not line.strip().startswith("#"))
    tags = re.findall(r"^\s*image:\s*(soc-platform\S*)", body, re.M)
    assert tags, "no soc-platform image found in docker-compose.yml"
    for tag in tags:
        assert not re.search(r":\d+\.\d+", tag), (
            f"image tag {tag!r} hard-codes a version; tag the build from "
            f"soc_core/version.py instead")


def test_the_changelog_covers_the_current_version():
    """A changelog that stops one version behind is a changelog nobody trusts."""
    changelog = ROOT / "CHANGELOG.md"
    if not changelog.exists():
        pytest.skip("no CHANGELOG.md")

    from soc_core import version as version_module

    text = changelog.read_text(encoding="utf-8")
    assert f"[{version_module.__version__}]" in text, (
        f"CHANGELOG.md has no section for {version_module.__version__}; the "
        f"version was bumped and the changelog was not written")
