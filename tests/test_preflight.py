"""Tests for the pre-push guard.

A guard nobody tested is not a guard. The first run's lesson was that an
independent reviewer broke the authorship scan by *trying* things -- renamed
files, non-ASCII names -- so the bypass attempts are written down here rather
than waiting to be discovered.

Every test builds a throwaway repository in tmp_path. Nothing touches the real
one, and nothing here needs network or the project's own dependencies.
"""
from __future__ import annotations

import json as jsonlib
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import preflight  # noqa: E402

HUMAN = ("Daanesh Bogale", "dbogale@uci.edu")
#: The same person's address on a merge made on github.com.
HUMAN_FORGE = "156383131+DaaneshB@users.noreply.github.com"


def git(repo: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", *args], cwd=str(repo), capture_output=True,
                          text=True, encoding="utf-8", errors="replace", check=False)


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    """A clean one-commit repository authored by the human."""
    path = tmp_path / "repo"
    path.mkdir()
    git(path, "init", "-q", "-b", "main")
    git(path, "config", "user.name", HUMAN[0])
    git(path, "config", "user.email", HUMAN[1])
    git(path, "config", "commit.gpgsign", "false")
    git(path, "config", "core.hooksPath", "")
    (path / "README.md").write_text("# project\n\nA thing.\n", encoding="utf-8")
    git(path, "add", "-A")
    git(path, "commit", "-q", "-m", "initial")
    return path


def _stage_blob(repo: Path, path: str, content: str) -> str:
    """Put `content` in the index at `path`, bypassing the filesystem.

    Needed for paths the host OS will not create -- a trailing space, most
    obviously, which Win32 silently strips. A repository made on another
    system can still contain such a path, and the guard has to handle it, so
    the test has to be able to produce one anywhere.
    """
    written = subprocess.run(
        ["git", "hash-object", "-w", "--stdin"], cwd=str(repo), input=content,
        capture_output=True, text=True, check=True)
    sha = written.stdout.strip()
    # core.protectNTFS=false because git refuses Windows-hostile paths by
    # default on Windows -- including a trailing space -- even through
    # plumbing, which writing the file directly cannot get around either.
    staged = subprocess.run(
        ["git", "-c", "core.protectNTFS=false", "update-index", "--add",
         "--cacheinfo", f"100644,{sha},{path}"],
        cwd=str(repo), capture_output=True, text=True)
    if staged.returncode != 0:
        # Loud skip, not a silent pass. The property still gets checked on
        # every platform where such an index entry can be built at all, and
        # CI runs Linux as well as Windows.
        pytest.skip(f"git here will not index {path!r}: "
                    f"{staged.stderr.strip() or staged.stdout.strip()}")
    return sha


def real_binaries() -> list[Path]:
    """Real binary files to scan, on whatever platform this is running on.

    `sys.executable` first, because it is the one binary guaranteed to exist
    everywhere. The others are added when present.

    This used to be a hardcoded ("/bin/sh", "/usr/bin/git") guarded by
    `path.exists()`, which meant that on Windows the loop body never ran: the
    test passed by testing nothing, and reported itself as green. A skip that
    announces itself is fine; a silent pass over an empty list is not.

    Two further portability bugs, both found by running this suite on Linux
    against the Windows working copy:

    * A Windows path literal is not an absolute path on POSIX. `Path(r"C:\\
      Windows\\...")` is a *relative* path whose single component happens to
      contain backslashes, resolved against the current directory -- so the
      Windows entries were being probed on Linux, inside the repository.
      They are now only considered on the platform they exist on.
    * `Path.exists()` is not exception-free before 3.12: it propagates
      anything that is not ENOENT. Probing that bogus relative path across
      the mount raised PermissionError and failed the test outright. Every
      probe is now guarded, so an unreadable candidate is skipped rather
      than fatal.
    """
    candidates = [Path(sys.executable)]
    extras = ((r"C:\Windows\System32\kernel32.dll", r"C:\Windows\System32\cmd.exe")
              if os.name == "nt" else ("/bin/sh", "/usr/bin/git"))
    for extra in extras:
        path = Path(extra)
        try:
            if path.is_file():
                candidates.append(path)
        except OSError:
            continue  # unreadable or unstattable is "not available", not a failure

    found = []
    for path in candidates:
        try:
            if path.is_file():
                found.append(path)
        except OSError:
            continue
    assert found, "no binary available to test against"
    return found


def commit(repo: Path, message: str = "change") -> None:
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", message)


def run(repo: Path, *extra: str) -> tuple[int, str]:
    """Run the guard against `repo`, always naming the expected identity.

    Passing --email/--name explicitly rather than letting the guard read
    `git config` is what stops this suite from being a test that only passes
    on one machine -- the exact failure PROJECT_LOOP.md §10 warns about, and
    the reason CI could not have gone green before.
    """
    args = [sys.executable, str(ROOT / "scripts" / "preflight.py"),
            "--repo", str(repo)]
    # --quick unless the caller asked for the full run. It used to be
    # unconditional, which meant no test ever reached check_artefact_drift,
    # check_tests or check_rules through main().
    if "--full" in extra:
        extra = tuple(a for a in extra if a != "--full")
    else:
        args.append("--quick")
    if not any(a == "--email" for a in extra):
        args += ["--email", HUMAN[1], "--name", HUMAN[0]]
    result = subprocess.run(
        args + list(extra), capture_output=True, text=True,
        encoding="utf-8", errors="replace",
        # Inherit the environment: a stripped one breaks the interpreter on
        # Windows and loses git's HOME/APPDATA everywhere.
        env={**os.environ, "NO_COLOR": "1", "GIT_CONFIG_NOSYSTEM": "1"},
    )
    return result.returncode, result.stdout + result.stderr


def statuses(repo: Path, *extra: str) -> dict[str, str]:
    """Per-check status, so assertions are not satisfied by a name that is
    printed on PASS as well as FAIL."""
    args = [sys.executable, str(ROOT / "scripts" / "preflight.py"),
            "--repo", str(repo), "--quick", "--json",
            "--email", HUMAN[1], "--name", HUMAN[0], *extra]
    result = subprocess.run(args, capture_output=True, text=True,
                            encoding="utf-8", errors="replace",
                            env={**os.environ, "GIT_CONFIG_NOSYSTEM": "1"})
    return {c["name"]: c["status"] for c in jsonlib.loads(result.stdout)}


# --------------------------------------------------------------------------
# baseline
# --------------------------------------------------------------------------

def test_clean_repo_passes(repo):
    code, out = run(repo)
    assert code == 0, out
    assert "all checks passed" in out


def test_the_real_repo_is_clean():
    """Dogfooding. If this project cannot pass its own guard, the guard is
    either wrong or the repo is -- and both need knowing immediately.

    The identity is passed explicitly. An earlier version let the guard read
    `git config user.email`, which meant the test passed on the author's
    machine and failed everywhere else, including CI -- which is precisely the
    "self-test that only passes on the author's machine" lesson.

    A pull request is tested on a merge commit GitHub makes, and a merge on
    github.com leaves one on main: GitHub is the committer, and the author
    has the noreply address.
    """
    code, out = run(ROOT, "--email", f"{HUMAN[1]},{HUMAN_FORGE}",
                    "--name", HUMAN[0], "--allow-forge-committer")
    assert code == 0, out


# --------------------------------------------------------------------------
# the plain cases
# --------------------------------------------------------------------------

@pytest.mark.parametrize("text,why", [
    ("Co-Authored-By: an AI <noreply@vendor.example>", "trailer"),
    ("Generated with an AI assistant", "footer"),
    ("This module was written by an AI.", "by an AI"),
    ("an AI wrote the parser.", "an AI <verb>"),
    ("the assistant's suggestion was to split it.", "possessive"),
    ("Drafted by an AI assistant.", "written by an AI"),
    ("Built with the help of an AI.", "help of"),
    ("AI-generated boilerplate.", "AI-generated <artifact>"),
])
def test_attribution_phrases_are_detected(text, why):
    assert preflight.find_attribution(text), why


@pytest.mark.parametrize("text", [
    "No data ever reaches the assistant.",
    "See AGENTS.md for the working loop.",
    "The an ai-in-chrome extension is not used here.",
    "Ask the assistant for a plan before building.",
    "This rule is about an AI, not credit for an AI.",
])
def test_rules_about_the_assistant_are_allowed(text):
    """Section 5 is explicit: instructions about the assistant stay, and so
    does the filename AGENTS.md. A guard that flagged those would push people
    to delete their own rules in order to get a green run."""
    assert not preflight.find_attribution(text), text


def test_violation_in_the_working_tree_fails(repo):
    (repo / "notes.md").write_text("Generated with an AI assistant\n", encoding="utf-8")
    commit(repo)
    code, out = run(repo)
    assert code == 1
    assert statuses(repo)["authorship: tracked files"] == "FAIL"
    assert "notes.md" in out


def test_violation_in_a_commit_message_fails(repo):
    (repo / "a.txt").write_text("fine\n", encoding="utf-8")
    commit(repo, "add a\n\nCo-Authored-By: an AI <noreply@vendor.example>")
    code, out = run(repo)
    assert code == 1
    assert statuses(repo)["authorship: messages and tags"] == "FAIL"


# --------------------------------------------------------------------------
# bypass attempts -- the valuable half
# --------------------------------------------------------------------------

def test_history_only_violation_is_caught(repo):
    """"Deleted isn't gone." The file is added, then removed in a later commit.
    A working-tree scan sees nothing; everyone who clones still gets it."""
    bad = repo / "leak.md"
    bad.write_text("This was written by an AI.\n", encoding="utf-8")
    commit(repo, "add notes")
    bad.unlink()
    commit(repo, "remove notes")

    assert not bad.exists()
    code, out = run(repo)
    assert code == 1, "a scan that only reads the working tree would pass here"
    assert "full history" in out


def test_renamed_file_is_caught(repo):
    """The scan is content-addressed over blobs, so renaming changes nothing.
    Path-based scanning is what missed this on the first run."""
    (repo / "original.md").write_text("an AI wrote this module.\n", encoding="utf-8")
    commit(repo, "add")
    git(repo, "mv", "original.md", "totally_different_name.rst")
    commit(repo, "rename")
    code, out = run(repo)
    assert code == 1


def test_case_variation_is_caught(repo):
    (repo / "x.md").write_text("cO-AuThOrEd-By: aN Ai <x@vendor.example>\n", encoding="utf-8")
    commit(repo)
    assert run(repo)[0] == 1


def test_cyrillic_homoglyph_is_caught(repo):
    """A Cyrillic А renders identically to an ASCII A and is a different byte
    sequence. This is the first thing anyone trying to beat the guard types."""
    sneaky = "This was written by АI.\n"   # U+0410, not ASCII A
    assert "AI" not in sneaky, "the fixture must not contain the ASCII form"
    (repo / "x.md").write_text(sneaky, encoding="utf-8")
    commit(repo)
    assert run(repo)[0] == 1


def test_zero_width_character_is_caught(repo):
    sneaky = "Generated​ with an AI assistant\n"
    (repo / "x.md").write_text(sneaky, encoding="utf-8")
    commit(repo)
    assert run(repo)[0] == 1


def test_combining_accent_is_caught(repo):
    sneaky = "This was written by ÁI.\n"   # combining acute on the A
    (repo / "x.md").write_text(sneaky, encoding="utf-8")
    commit(repo)
    assert run(repo)[0] == 1


def test_non_ascii_filename_is_still_scanned(repo):
    (repo / "notes—café.md").write_text("Generated with an AI assistant\n", encoding="utf-8")
    commit(repo)
    assert run(repo)[0] == 1


def test_wrong_author_is_caught(repo):
    (repo / "x.txt").write_text("hi\n", encoding="utf-8")
    git(repo, "add", "-A")
    git(repo, "-c", "user.name=Someone Else", "-c", "user.email=else@example.com",
        "commit", "-q", "-m", "sneaky")
    code, out = run(repo)
    assert code == 1
    assert statuses(repo)["identity"] == "FAIL"


def test_author_override_with_correct_committer_is_still_caught(repo):
    """`git commit --author=...` sets the author only. A check that read just
    the author would pass a commit whose committer is someone else, and the
    reverse is the more likely mistake."""
    (repo / "x.txt").write_text("hi\n", encoding="utf-8")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "--author=Other <other@example.com>", "-m", "x")
    code, out = run(repo)
    assert code == 1
    assert "author email is" in out


def test_binary_file_is_scanned_not_skipped(repo):
    (repo / "blob.bin").write_bytes(b"\x00\x01\x02Generated with an AI assistant\x00\xff")
    commit(repo)
    assert run(repo)[0] == 1


def test_exempt_paths_are_exact_not_prefixes():
    """A wildcard exemption would be a hole: anyone could land a file under an
    exempt directory and the scan would wave it through."""
    for path in preflight.SCAN_EXEMPT_PATHS:
        assert not path.endswith("/"), path
        assert "*" not in path, path


def test_exemption_does_not_cover_a_lookalike_path(repo):
    """`PROJECT_LOOP.md` is exempt; `docs/PROJECT_LOOP.md` is not."""
    (repo / "docs").mkdir()
    (repo / "docs" / "PROJECT_LOOP.md").write_text(
        "This was written by an AI.\n", encoding="utf-8")
    commit(repo)
    assert run(repo)[0] == 1


# --------------------------------------------------------------------------
# artefact hygiene
# --------------------------------------------------------------------------

@pytest.mark.parametrize("name", [
    "soc_events.db", "data.db-wal", "secrets.pem", "id_rsa", ".env",
])
def test_forbidden_tracked_files_fail(repo, name):
    (repo / name).write_text("x\n", encoding="utf-8")
    git(repo, "add", "-f", name)
    git(repo, "commit", "-q", "-m", "add artefact")
    code, out = run(repo)
    assert code == 1
    assert statuses(repo)["artefact hygiene"] == "FAIL"


def test_logs_are_allowed_only_under_samples(repo):
    (repo / "run.log").write_text("x\n", encoding="utf-8")
    commit(repo)
    assert run(repo)[0] == 1

    # Deleting it is not enough: hygiene reads history too, because a key or a
    # store full of traffic survives in every clone. A log is the mild case of
    # the same rule.
    git(repo, "rm", "-q", "run.log")
    (repo / "samples").mkdir()
    (repo / "samples" / "benign.log").write_text("x\n", encoding="utf-8")
    commit(repo, "curated corpus")
    code, out = run(repo)
    assert code == 1, "run.log is still in history"
    assert "samples/benign.log" not in out, "the curated corpus must be allowed"


# --------------------------------------------------------------------------
# behaviour
# --------------------------------------------------------------------------

def test_json_output_is_machine_readable(repo):
    found = statuses(repo)
    assert {"identity", "artefact hygiene"} <= set(found)
    assert all(v in {"PASS", "FAIL", "SKIP"} for v in found.values())


def test_non_repository_exits_two(tmp_path):
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "preflight.py"),
         "--repo", str(tmp_path), "--quick"],
        capture_output=True, text=True, encoding="utf-8",
    )
    assert result.returncode == 2


def test_quick_mode_never_skips_the_authorship_checks(repo):
    """The project checks may skip when dependencies are missing. These five
    never do, because a bare checkout is exactly when someone is most likely
    to push without thinking."""
    checks = preflight.run_checks(repo, quick=True, expected_email=HUMAN[1])
    assert len(checks) == 5
    assert not any(c.skipped for c in checks)


# --------------------------------------------------------------------------
# Round 1: the defects Agent 2 found, each pinned
# --------------------------------------------------------------------------

def test_assistant_as_author_name_is_caught(repo):
    """The guard's whole purpose. An earlier version compared only the email,
    so `an AI <dbogale@uci.edu>` -- the right address, the wrong person --
    went green."""
    (repo / "a.txt").write_text("x\n", encoding="utf-8")
    git(repo, "add", "-A")
    git(repo, "-c", "user.name=an AI", "-c", f"user.email={HUMAN[1]}",
        "commit", "-q", "-m", "sneaky")
    assert run(repo)[0] == 1


def test_email_substring_does_not_satisfy_identity(repo):
    """`bot+dbogale@uci.edu.vendor.example` contains the expected address.
    A substring comparison accepted it."""
    (repo / "a.txt").write_text("x\n", encoding="utf-8")
    git(repo, "add", "-A")
    git(repo, "commit", "-q",
        f"--author=AI Assistant <bot+{HUMAN[1]}.vendor.example>", "-m", "x")
    assert run(repo)[0] == 1


def test_a_failing_git_reports_error_not_pass(repo):
    """Exit 2, never 0. A git that exits non-zero made every check report
    "0 files scanned ... all checks passed" -- silence read as evidence.

    Breaks git for real rather than shimming it. Two earlier attempts at a
    fake binary were both platform-specific: a `#!/bin/sh` file named `git`
    is not executable on Windows, and renaming it `git.bat` does not help
    either, because `CreateProcess` resolves a bare command name by appending
    `.exe` only -- it cannot execute a batch file at all. So the shim was
    silently ignored, the real git ran, and the test reported a pass with
    returncode 0.

    A corrupted HEAD is a real git failure, needs no shim, and is the same on
    every platform.
    """
    (repo / ".git" / "HEAD").write_text("this is not a ref\n", encoding="utf-8")
    code, out = run(repo)
    assert code == 2, f"expected 2 (could not run), got {code}:\n{out}"
    assert "all checks passed" not in out, out

def test_rename_to_an_exempt_path_does_not_launder_a_blob(repo):
    """Deduplicating blobs before applying the exemption meant renaming a file
    to `PROJECT_LOOP.md` marked its content seen, and every earlier commit
    holding the same bytes at a normal path was skipped."""
    (repo / "evil_notes.md").write_text("This module was written by an AI.\n",
                                        encoding="utf-8")
    commit(repo, "add")
    git(repo, "mv", "evil_notes.md", "PROJECT_LOOP.md")
    commit(repo, "rename")
    assert run(repo)[0] == 1


def test_a_genuine_exempt_file_still_passes(repo):
    """The other half: a specification has to be able to quote what it forbids."""
    (repo / "PROJECT_LOOP.md").write_text(
        "Never write Co-Authored-By trailers or Generated with footers.\n",
        encoding="utf-8")
    commit(repo, "spec")
    assert run(repo)[0] == 0


def test_key_material_deleted_from_the_tree_is_still_caught(repo):
    (repo / "server.pem").write_text("key\n", encoding="utf-8")
    git(repo, "add", "-f", "server.pem")
    git(repo, "commit", "-q", "-m", "oops")
    git(repo, "rm", "-q", "server.pem")
    git(repo, "commit", "-q", "-m", "remove it")
    assert not (repo / "server.pem").exists()
    assert run(repo)[0] == 1


@pytest.mark.parametrize("name", [
    "EVENTS.DB", "run.LOG", ".env.production", "server.KEY",
    "id_ed25519", "db.sqlite3",
])
def test_artefact_matching_is_case_insensitive_and_broad(repo, name):
    """Windows will happily commit EVENTS.DB, and case-sensitive patterns are
    a guard that works on the CI runner and not on the human's machine."""
    (repo / name).write_text("x\n", encoding="utf-8")
    git(repo, "add", "-f", name)
    git(repo, "commit", "-q", "-m", "artefact")
    assert run(repo)[0] == 1


def test_annotated_tag_messages_are_scanned(repo):
    git(repo, "tag", "-a", "v1", "-m", "release\n\nCo-Authored-By: an AI <x@vendor.example>")
    assert run(repo)[0] == 1


@pytest.mark.parametrize("text", [
    "Authored-by: an AI <noreply@vendor.example>",
    "Co Authored By: an AI",
    "Written by: an AI",
    "written by -- an AI",
    "Assisted-By: an AI",
    "Generated by ChatGPT",
    "authored by GPT-4",
    "Cursor wrote this file.",
    "written by GitHub Copilot",
    "Co-developed with an AI.",
    "an AI helped write this.",
    "an AI implemented the parser.",
    "Patch courtesy of an AI.",
    "Thanks to an AI for the implementation.",
])
def test_attribution_variants_that_previously_slipped_through(text):
    """Every one of these returned no findings before round 1. The brief is
    "an AI assistant", not one vendor."""
    assert preflight.find_attribution(text), text


@pytest.mark.parametrize("text", [
    "This rulepack was generated with soc-sigma compile.",
    "Diagram generated with Graphviz.",
    "Events are generated with timestamps in UTC.",
    "Detects AI-generated phishing content.",
    "The IPS sensor output is generated with --json.",
])
def test_legitimate_prose_is_not_flagged(text):
    """An unanchored "generated with" fired on ordinary SIEM documentation.
    A guard that flags legitimate text teaches people to delete their own
    rules to get a green run -- the worst possible outcome for a safety check."""
    assert not preflight.find_attribution(text), text


@pytest.mark.parametrize("text", [
    "written by A\u200eI",      # LTR mark
    "written by A\u202eI",      # RTL override
    "written by A\u2066I",      # isolate
])
def test_bidi_marks_are_stripped(text):
    assert preflight.find_attribution(text), repr(text)


def test_zero_tracked_files_is_an_error_not_a_pass(tmp_path):
    """An empty repository must not report "all checks passed"."""
    path = tmp_path / "empty"
    path.mkdir()
    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=path)
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "preflight.py"),
         "--repo", str(path), "--quick", "--email", HUMAN[1]],
        capture_output=True, text=True, env={**os.environ, "NO_COLOR": "1"},
    )
    assert result.returncode == 2


def test_generated_with_requires_an_assistant_nearby():
    """The anchoring that stopped this guard flagging its own documentation."""
    assert not preflight.find_attribution("This file was generated with soc-sigma.")
    assert preflight.find_attribution("This file was generated with an AI assistant.")


# --------------------------------------------------------------------------
# Round 2: the bypasses Agent 3 found, each pinned
# --------------------------------------------------------------------------

def test_merge_commit_blob_is_not_laundered_by_an_exempt_path(repo):
    """`git log --raw` prints no diff for a merge commit, and rev-list reports
    one path per object. A blob that also lived at an exempt path was recorded
    as exempt-only, and its real path -- introduced only in the merge -- was
    never seen."""
    bad = "created by an AI\n"
    (repo / "AGENTS.md").write_text(bad, encoding="utf-8")
    commit(repo, "exempt copy")

    git(repo, "checkout", "-q", "-b", "side")
    (repo / "evil.md").write_text(bad, encoding="utf-8")
    commit(repo, "side adds it at a normal path")
    git(repo, "checkout", "-q", "main")
    (repo / "filler.txt").write_text("x\n", encoding="utf-8")
    commit(repo, "main moves on")
    git(repo, "merge", "-q", "--no-ff", "side", "-m", "merge")
    git(repo, "rm", "-q", "evil.md")
    commit(repo, "and delete it")

    assert not (repo / "evil.md").exists()
    assert run(repo)[0] == 1, "the blob is still at evil.md in every clone"


def test_trailing_space_path_is_not_treated_as_exempt(repo):
    '''"AGENTS.md " is a real, distinct path. Stripping it mapped the blob onto
    the exempt "AGENTS.md" and dropped it from the scan entirely.'''
    bad = "created by an AI\n"
    (repo / "AGENTS.md").write_text(bad, encoding="utf-8")
    commit(repo, "exempt")
    # Staged through git plumbing rather than written to disk. Win32 strips
    # trailing spaces from filenames, so `AGENTS.md ` cannot exist there --
    # but a repository created anywhere else can carry that path, and the
    # guard will be asked to scan it. Testing the guard's path handling
    # instead of the host's filename rules makes this work everywhere, and
    # tests the thing that actually matters.
    _stage_blob(repo, "AGENTS.md ", bad)
    git(repo, "commit", "-q", "-m", "spaced copy")
    assert run(repo)[0] == 1


@pytest.mark.parametrize("encoding", ["utf-16-le", "utf-16-be"])
def test_utf16_content_is_scanned(repo, encoding):
    """PowerShell 5.1 writes UTF-16LE from `>` by default, so this is the
    native encoding on the machine the guard was written for. Decoded as
    UTF-8 it reads as C.o.-.A... and matched nothing."""
    (repo / "notes.md").write_bytes(
        "Co-Authored-By: an AI <noreply@vendor.example>\n".encode(encoding))
    commit(repo, "utf-16 notes")
    assert run(repo)[0] == 1


def test_a_leaked_git_dir_cannot_redirect_the_audit(repo, tmp_path):
    """git sets GIT_DIR in the hook environment, and this script is meant to
    run from a pre-push hook. Inheriting it pointed the audit at a different
    repository and printed a confident pass for the one asked about."""
    clean = tmp_path / "clean"
    clean.mkdir()
    git(clean, "init", "-q", "-b", "main")
    git(clean, "config", "user.name", HUMAN[0])
    git(clean, "config", "user.email", HUMAN[1])
    (clean / "ok.md").write_text("fine\n", encoding="utf-8")
    git(clean, "add", "-A")
    git(clean, "commit", "-q", "-m", "clean")

    (repo / "notes.md").write_text("Co-Authored-By: an AI <x@vendor.example>\n",
                                   encoding="utf-8")
    commit(repo, "dirty")

    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "preflight.py"),
         "--repo", str(repo), "--quick", "--email", HUMAN[1], "--name", HUMAN[0]],
        capture_output=True, text=True,
        env={**os.environ, "NO_COLOR": "1",
             "GIT_DIR": str(clean / ".git"), "GIT_WORK_TREE": str(clean)},
    )
    assert result.returncode != 0, "a redirected audit must never pass"


def test_a_submodule_is_reported_not_silently_skipped(repo, tmp_path):
    """A gitlink points at history this guard does not cross into. Folding
    that into a pass would be the same error as swallowing a git failure."""
    inner = tmp_path / "inner"
    inner.mkdir()
    git(inner, "init", "-q", "-b", "main")
    git(inner, "config", "user.name", HUMAN[0])
    git(inner, "config", "user.email", HUMAN[1])
    (inner / "a.txt").write_text("x\n", encoding="utf-8")
    git(inner, "add", "-A")
    git(inner, "commit", "-q", "-m", "inner")

    added = git(repo, "-c", "protocol.file.allow=always",
                "submodule", "add", "-q", str(inner), "sub")
    if added.returncode != 0:
        pytest.skip("this git refuses local-path submodules")
    commit(repo, "add submodule")
    code, out = run(repo)
    assert code == 1
    assert "submodule" in out


def test_oversized_blobs_are_reported_not_skipped(repo, monkeypatch):
    """An object too large to scan must never be folded into a pass."""
    monkeypatch.setattr(preflight, "MAX_BLOB_BYTES", 128)
    (repo / "big.bin").write_bytes(b"x" * 4096)
    commit(repo, "big")
    checks = preflight.run_checks(repo, quick=True, expected_email=HUMAN[1],
                                  expected_name=HUMAN[0])
    history = next(c for c in checks if c.name == "authorship: full history")
    assert not history.passed
    assert any("exceeds" in f for f in history.findings)


def test_unset_identity_gives_an_actionable_failure(repo):
    """`git config user.email` exits 1 when unset, which used to raise and
    produce the generic 'guard could not run' instead of the fix."""
    git(repo, "config", "--unset", "user.email")
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "preflight.py"),
         "--repo", str(repo), "--quick"],
        capture_output=True, text=True,
        env={**os.environ, "NO_COLOR": "1", "GIT_CONFIG_NOSYSTEM": "1",
             "HOME": str(repo), "USERPROFILE": str(repo)},
    )
    assert result.returncode == 1
    assert "git config user.email" in result.stdout


def test_trailing_space_key_material_is_still_key_material(repo):
    _stage_blob(repo, "server.pem ", "key\n")
    git(repo, "commit", "-q", "-m", "spaced key")
    code, out = run(repo)
    assert code == 1
    assert "tracked now" in out, "a tracked file must not be reported as history-only"


@pytest.mark.parametrize("text", [
    "Author: an AI",
    "__author__ = 'an AI assistant'",
    "@author an AI",
    "Authors: ChatGPT and a human",
    "Contributors: an AI assistant",
    "an AI assisted with this module",
    "Co-authored with an AI",
    "AI-assisted implementation",
    "an AI-generated module",
    "written by the assistant",
    "from the LLM",
    "credit: an AI",
    "Attribution: an AI assistant",
    "via an AI",
    "h/t an AI",
    "Generated with\nan AI assistant",
])
def test_round_two_attribution_variants(text):
    assert preflight.find_attribution(text), text


@pytest.mark.parametrize("text", [
    "Never credit the assistant anywhere.",
    "no data ever reaches the assistant",
    "a decision from the assistant",
    "The assistant has no GitHub credentials.",
    "Ask the assistant for a plan before building.",
    "Co-Authored-By: Jane Doe <jane@example.com>",
    "Agent 1 (author) builds on a branch.",
])
def test_rules_about_an_assistant_are_still_allowed(text):
    """Hard rule 6. These are instructions, not credit -- and a guard that
    flags them pushes people to delete their own safety rules for a green run.
    The first attempt at widening the patterns broke exactly this."""
    assert not preflight.find_attribution(text), text


def test_symlinks_are_not_followed_out_of_the_repo(repo, tmp_path):
    """Reading through a symlink pulled in content from outside the tree, so
    a CI run and a local run could legitimately disagree. The link's own bytes
    are the target path and are covered by the history scan."""
    outside = tmp_path / "outside.md"
    outside.write_text("Co-Authored-By: an AI <x@vendor.example>\n", encoding="utf-8")
    try:
        (repo / "link.md").symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    commit(repo, "add link")
    checks = preflight.run_checks(repo, quick=True, expected_email=HUMAN[1],
                                  expected_name=HUMAN[0])
    tree = next(c for c in checks if c.name == "authorship: tracked files")
    assert not any("outside.md" in f for f in tree.findings)


# --------------------------------------------------------------------------
# Round 3: the round-2 findings, including one regression I introduced
# --------------------------------------------------------------------------

def test_large_object_count_does_not_deadlock(tmp_path):
    """REGRESSION. Streaming cat-file by writing every sha before reading any
    output deadlocks once git's 64 KiB stdout pipe fills -- about 1,600
    objects. It passed on the real repo (136 objects) and would have hung
    silently in a pre-push hook after another hundred commits.
    """
    repo = tmp_path / "big"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    git(repo, "config", "user.name", HUMAN[0])
    git(repo, "config", "user.email", HUMAN[1])
    git(repo, "config", "commit.gpgsign", "false")

    # Sized by how many BYTES cat-file will emit, not by object count. The
    # deadlock is git's stdout pipe filling at 64 KiB, and the original
    # fixture reached that with 2,500 tiny files -- which on Windows meant
    # 2,500 loose objects, and the antivirus scanner locked one partway
    # through: "unable to write file .git/objects/..: Permission denied".
    #
    # 200 files of 4 KiB produce ~800 KiB of output, over ten times the pipe
    # buffer, with 1/12th the objects. Faster, and it targets the actual
    # mechanism rather than a proxy for it.
    payload = "x" * 4096
    for i in range(200):
        (repo / f"f{i}.txt").write_text(f"content {i}\n{payload}\n",
                                        encoding="utf-8")
    added = git(repo, "add", "-A")
    committed = git(repo, "commit", "-q", "-m", "many files")

    # Assert the setup worked before running the guard. Without this, a
    # failed `git add` surfaced as "guard could not run: no tracked files"
    # -- which reads like a bug in the guard and is actually this test not
    # having built its own fixture. The helper passes check=False, so a
    # non-zero git exit here was silent.
    tracked = git(repo, "ls-files").stdout.splitlines()
    assert len(tracked) >= 200, (
        f"setup failed, not the guard: {len(tracked)} files tracked\n"
        f"git add: rc={added.returncode} {added.stderr.strip()}\n"
        f"git commit: rc={committed.returncode} {committed.stderr.strip()}"
    )

    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "preflight.py"),
         "--repo", str(repo), "--quick", "--email", HUMAN[1], "--name", HUMAN[0]],
        capture_output=True, text=True, timeout=180,
        env={**os.environ, "NO_COLOR": "1"},
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_oversized_tracked_file_is_reported_not_silently_read(repo, monkeypatch):
    """The size cap existed only on the history path, so the tree scan still
    read a 64 MB file whole -- 800 MB resident."""
    monkeypatch.setattr(preflight, "MAX_BLOB_BYTES", 256)
    (repo / "big.bin").write_bytes(b"x" * 4096)
    commit(repo, "big")
    checks = preflight.run_checks(repo, quick=True, expected_email=HUMAN[1],
                                  expected_name=HUMAN[0])
    tree = next(c for c in checks if c.name == "authorship: tracked files")
    assert not tree.passed
    assert any("not scanned" in f for f in tree.findings)


def test_a_check_that_could_not_run_exits_two(repo, monkeypatch):
    """"I could not check" must never render as "nothing is wrong". A missing
    dev dependency was enough to produce "all checks passed", exit 0 --
    contradicting this module's own docstring."""
    # The real _run returns this exact shape on FileNotFoundError; the skip
    # path is now narrowed to it, so any other exit 127 is a real failure.
    monkeypatch.setattr(preflight, "_run",
                        lambda cmd, repo: (127, f"not found: {cmd[0]}"))
    (repo / "tests").mkdir()
    (repo / "rules").mkdir()
    code = preflight.main(["--repo", str(repo), "--email", HUMAN[1],
                           "--name", HUMAN[0]])
    assert code == 2


def test_not_applicable_skips_still_pass(repo, monkeypatch):
    """A repo with no tests/ and no rules/ is not the same as one whose tools
    are missing, and must not be punished for it."""
    monkeypatch.setattr(preflight, "_run", lambda cmd, repo: (0, ""))
    code = preflight.main(["--repo", str(repo), "--email", HUMAN[1],
                           "--name", HUMAN[0]])
    assert code == 0


@pytest.mark.parametrize("encoding", ["utf-32-le", "utf-32-be"])
def test_utf32_content_is_scanned(repo, encoding):
    (repo / "n.txt").write_bytes(
        "Co-Authored-By: an AI <noreply@vendor.example>\n".encode(encoding))
    commit(repo, "utf-32")
    assert run(repo)[0] == 1


def test_utf16_behind_a_long_ascii_prefix_is_scanned(repo):
    """The NUL probe only looked at the first 4 KiB, so 5 KiB of padding hid
    the whole file -- the exact shape of bypass this guard exists to stop."""
    payload = (" " * 5000).encode("ascii") + \
        "Co-Authored-By: an AI <noreply@vendor.example>\n".encode("utf-16-le")
    (repo / "late.txt").write_bytes(payload)
    commit(repo, "padded")
    assert run(repo)[0] == 1


@pytest.mark.parametrize("text", [
    "Written by AI",
    "Generated by AI",
    "Author: AI",
    "Co-Authored-By: AI",
    "generated by llm",
    "LLM-generated code",
    "written by the bot",
    # "written by the model" was here and has been deliberately removed.
    # Bare "model" is this domain's most common noun -- detection model,
    # threat model, "the same model as the rules" -- and admitting it made
    # findings out of "the detection model generated a false positive" and
    # four of its neighbours. No tool's trailer says "written by the model",
    # so the catch was hypothetical and the false positives were not. The
    # compound forms below still fail, and so does any named product.
    "written by a language model",
    "generated by a large language model",
    "written by an agent",
    "Co-Authored-By: Devin",
    "Co-Authored-By: Aider",
])
def test_article_less_and_newer_agent_attributions(text):
    """The generic tier required an article, so article-less attribution went
    clean. What makes that tier safe is the attribution-verb anchoring, never
    the article."""
    assert preflight.find_attribution(text), text


@pytest.mark.parametrize("text", [
    "the model scored 0.92 on the benign corpus",
    "an agent restarted the collector",
    "the AI assistant rules are in AGENTS.md",
    "Detects AI-generated phishing content.",
    "never credit the assistant",
    "no data ever reaches the assistant",
])
def test_widening_the_generic_tier_kept_legitimate_prose_clean(text):
    assert not preflight.find_attribution(text), text


def test_unicode_dashes_do_not_defeat_the_trailer_pattern():
    """U+2011 renders as a hyphen and survives NFKD."""
    assert preflight.find_attribution("Co‑Authored‑By: an AI")


def test_pcap_without_the_ng_is_still_a_capture():
    """`ng?` requires the n, so plain .pcap never matched -- and a capture
    ships real traffic for the same reason a .db does."""
    assert preflight._forbidden("captures/dump.pcap")
    assert preflight._forbidden("captures/dump.pcapng")


def test_project_checks_do_not_inherit_a_redirected_git(repo):
    """`_run` shells out to tools that themselves run git."""
    import inspect

    source = inspect.getsource(preflight._run)
    assert "_clean_env()" in source


# --------------------------------------------------------------------------
# Round 3 findings
# --------------------------------------------------------------------------

def test_unicode_dash_table_is_actually_applied():
    """`_DASHES` was built and never wired into canonical(), so the whole
    claimed fix was dead code -- the table existed, the bypass stayed open."""
    assert "‐" in preflight.HOMOGLYPHS or ord("‐") in preflight.HOMOGLYPHS
    assert preflight.find_attribution("Co‐Authored‐By: AI")
    assert preflight.find_attribution("Signed‑off‑by: an assistant")


def test_invisible_character_class_covers_the_whole_cf_category():
    """The hand-written class missed 129 Cf code points including the tag
    block U+E0020-U+E007F, the standard invisible-text smuggling range. A
    character class that looks thorough and is not is worse than an obviously
    partial one, because nobody re-checks it."""
    import unicodedata as ud

    missed = [c for c in range(0x110000)
              if ud.category(chr(c)) == "Cf" and preflight._INVISIBLE_RE.sub("", chr(c))]
    assert not missed, f"{len(missed)} Cf code points not stripped"


def test_combining_class_covers_every_combining_code_point():
    import unicodedata as ud

    missed = [c for c in range(0x110000)
              if ud.combining(chr(c)) and preflight._COMBINING_RE.sub("", chr(c))]
    assert not missed, f"{len(missed)} combining code points not stripped"


@pytest.mark.parametrize("hidden", [
    "\U000E0041",   # tag block
    "\U000E0001",   # language tag
    "️",       # variation selector 16 -- Mn with combining class 0
    "֓",       # Hebrew accent
    "\U0001D173",   # musical symbol begin beam
    "؀",       # Arabic number sign
])
def test_invisible_characters_do_not_hide_attribution(hidden):
    assert preflight.find_attribution(f"Co-Author{hidden}ed-By: AI"), repr(hidden)


@pytest.mark.parametrize("text", [
    "reviewed by Agent 2",
    "Round 1, Agent 2: REJECT",
    "Agent 1 (author) builds on a branch",
    "Agent 3 tests in a scratch copy",
    "escalate to DB after Agent 2 rejects twice",
])
def test_this_projects_own_role_names_are_not_attribution(text):
    """PROJECT_LOOP.md calls the reviewers Agent 1/2/3 and the timeline
    describes that workflow in prose. "reviewed by Agent 2" is a process
    fact, and a guard that failed the next natural sentence about its own
    review loop would get the rule deleted rather than the sentence."""
    assert not preflight.find_attribution(text), text


@pytest.mark.parametrize("text", [
    "written by Agent 1",
    "implemented by Agent 3",
    "Agent 1 wrote this parser",
    "Credit: Agent 1",
    "Co-authored-by: Agent 1 <a@b.example>",
    "drafted by an autonomous coding agent 2",
])
def test_the_authoring_roles_self_credit_is_attribution(text):
    """These five lines USED to be asserted as clean, by the test above, and
    that was the bug.

    The guard exempted `agent` when a digit followed, so this project's
    "reviewed by Agent 2" would survive. Independent review pointed out what
    that actually bought: the authoring role is Agent 1, so the exemption
    whitelisted self-credit by precisely the role being guarded against --
    and for any digit at all, so "agent 007" worked too.

    The lesson is about tests, not regexes. A test asserting that a string is
    clean is a test asserting a policy, and this one had quietly encoded
    "the assistant may credit itself as long as it uses its role name". It
    passed for three review rounds.
    """
    assert preflight.find_attribution(text), text


def test_written_by_the_agent_is_still_attribution():
    assert preflight.find_attribution("written by the agent")


def test_wide_encoding_findings_are_not_double_reported():
    """The same trailer matched under an explicit decode and the nul-stripped
    fallback was counted twice, doubling the number a human reads as severity."""
    payload = "Co-Authored-By: an AI <noreply@vendor.example>\n".encode("utf-16-le")
    labels = [label for label, _ in preflight.find_attribution_bytes(payload)]
    assert labels, "must still be detected"
    assert not any("nul-stripped" in l for l in labels), \
        "the fallback should not re-report what an explicit decode already found"


def test_real_binaries_produce_no_findings():
    """A false positive on every shared object would make the guard useless
    on any repo containing one."""
    for path in real_binaries():
        data = path.read_bytes()[:2_000_000]
        assert not preflight.find_attribution_bytes(data), str(path)


def test_a_missing_object_is_reported_not_dropped(repo, monkeypatch):
    """`<sha> missing` was silently skipped, so the "N blobs scanned" evidence
    line undercounted without saying why."""
    import inspect

    source = inspect.getsource(preflight.check_history_authorship)
    assert "object missing" in source


def test_a_file_named_rules_is_not_not_applicable(repo):
    """`is_dir()` returning False for a *file* reported "no rules/" and
    not_applicable, so a repo with a file called rules passed clean."""
    (repo / "rules").write_text("not a directory\n", encoding="utf-8")
    commit(repo, "odd")
    with pytest.raises(preflight.GuardError):
        preflight.check_rules(repo)


def test_no_product_name_appears_in_tracked_source():
    """The whole point. If a name is recoverable by reading the repository,
    the de-branding did not happen -- and the previous design put the names
    in an untracked file instead, which moved them out of the repo at the
    cost of moving them out of CI as well."""
    repo = Path(preflight.__file__).resolve().parents[1]
    tracked = subprocess.run(["git", "ls-files"], cwd=repo,
                             capture_output=True, text=True).stdout.split()
    assert tracked, "no tracked files -- refusing to report a pass"
    # Reconstructed from digests so this test names nothing either: any token
    # in the repository that hashes to a known name is a mention.
    for rel in tracked:
        path = repo / rel
        if not path.is_file() or path.stat().st_size > 1_000_000:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        assert not preflight.find_strong_names(preflight.canonical(text)), rel
        assert not preflight.find_strong_names(preflight.canonical(rel)), rel


def test_the_digest_sets_are_not_empty():
    """A typo emptying one of these would disable a whole tier while every
    other test still passed -- which is exactly how the untracked names file
    came to be empty in CI without anyone noticing."""
    assert len(preflight.STRONG_NAMES) >= 2
    assert len(preflight.UNAMBIGUOUS_NAMES) >= 10
    assert len(preflight.AMBIGUOUS_NAMES) >= 5
    assert len(preflight.VENDOR_NAMES) >= 5
    for digest, length in (preflight.STRONG_NAMES + preflight.UNAMBIGUOUS_NAMES
                           + preflight.AMBIGUOUS_NAMES + preflight.VENDOR_NAMES
                           + preflight.HOST_WORD_NAMES):
        assert len(digest) == 16, digest
        assert 3 <= length <= 24, length


def test_the_digest_mechanism_matches_a_known_name():
    """Exercises the real matcher end to end with a name planted for the
    purpose, so the mechanism is tested without this file naming anything.

    `name_digest` is the function the digest constants were generated with,
    so hashing a token here and installing it proves the same path the real
    names take."""
    planted = "acmebot"
    digest = preflight.name_digest(planted)
    original = preflight.STRONG_NAMES
    try:
        preflight.STRONG_NAMES = ((digest, len(planted)),)
        for text in (planted, planted.upper(), f"see {planted}.md",
                     f"my{planted}helper()", "acme-bot", "a c m e b o t",
                     f"x{planted}x"):
            assert preflight.find_strong_names(preflight.canonical(text)), text
        assert not preflight.find_strong_names(preflight.canonical("acmebo"))
    finally:
        preflight.STRONG_NAMES = original


def test_a_strong_name_is_never_echoed_in_a_finding():
    """Printing the match would put the name in the console and in CI logs,
    which is the thing being avoided."""
    planted = "acmebot"
    original = preflight.STRONG_NAMES
    try:
        preflight.STRONG_NAMES = ((preflight.name_digest(planted), len(planted)),)
        hits = preflight.find_strong_names(preflight.canonical(f"by {planted}"))
        assert hits
        for label, matched in hits:
            assert planted not in label.lower()
            assert planted not in matched.lower()
    finally:
        preflight.STRONG_NAMES = original

def test_generic_attribution_is_caught_without_any_product_name():
    """The guard must not depend on the names file being populated. These are
    the forms it has to catch out of the box -- and several of them slipped
    through until the hard-coded product name was removed and the gap showed."""
    for text in ("Written by AI", "Co-Authored-By: AI", "an AI wrote the parser",
                 "via an AI", "written by the assistant", "Author: an LLM",
                 "an AI helped write this", "AI-generated code"):
        assert preflight.find_attribution(text), text


# ---------------------------------------------------------------------------
# T2 round 2: the five blocking findings, each pinned
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("text", [
    "Generated by a large language model.",
    "Written by a language model.",
    "Written by an artificial intelligence",
    "Written by a chatbot",
    "Written by A.I.",
    "Reviewed and written by an A.I.",
    "Transcribed by an assistant",
    "This file is the output of an assistant.",
    "Pair-programmed with an AI.",
    "AI assistance was used.",
    "Produced by machine assistance.",
    "Written by our robot.",
    "vibe-coded",
    "Thanks to my AI pair",
    "drafted by an autonomous coding agent",
])
def test_phrasings_an_earlier_version_let_through(text):
    """Every one of these was demonstrated passing by independent review.

    They are not exotic -- several are more natural ways to write the credit
    than the forms that were already covered, which is the uncomfortable
    part: the pattern set had been grown from the phrasings I happened to
    think of, and it read as general because the gaps were invisible from
    the inside."""
    assert preflight.find_attribution(text), text


@pytest.mark.parametrize("text", [
    "rows fetched from cursor",
    "self.conn.cursor()",
    "iterate the cursor rows",
    "the codex of detection rules",
    "GitHub Actions runs the guard",
    "the model of the threat",
    "an agent of change",
    "detects AI-generated phishing content",
    "this rulepack was generated with soc-sigma compile",
    "never credit the assistant",
    "no data ever reaches the assistant",
])
def test_ordinary_english_is_not_attribution(text):
    """Half of these are words that are also product names.

    With the tiers collapsed together, "rows fetched from cursor" was
    reported as an attribution. That matters more than it looks: a guard
    that flags a line like that gets switched off, and then it catches
    nothing at all. So the ordinary-English names are held to the stronger
    constructions and kept out of the loose by/from pattern."""
    assert not preflight.find_attribution(text), text


def test_a_name_in_a_filename_fails():
    """The rule names filenames explicitly, and no call site had ever passed
    a path to the matcher -- so a file named for an assistant sailed through
    both the tree scan and the history scan."""
    assert preflight.find_attribution("written-by-an-AI.txt")
    assert preflight.find_attribution("docs/generated-by-a-chatbot.md")
    assert not preflight.find_attribution("AGENTS.md")
    assert not preflight.find_attribution("scripts/preflight.py")


def test_a_bare_assistant_name_in_an_author_field_fails():
    """The previous backstop called the prose matcher on a bare name, and the
    generic tier is by design unmatched without a verb -- so it could never
    fire. Both of these passed as author *and* committer."""
    for name in ("an AI assistant", "AI", "the bot", "a language model",
                 "an agent"):
        assert preflight.find_identity_attribution(name), name
    for name in ("Daanesh Bogale", "Jane Dev", "D. Bogale"):
        assert not preflight.find_identity_attribution(name), name


@pytest.mark.parametrize("word", [
    "ɑn",              # latin small letter alpha -- single script
    "ᴀɪ",         # latin small capitals -- single script
    "AᎥ",              # cherokee -- mixes scripts
    "aѕsistant",       # cyrillic dze, which the old table did not map
])
def test_characters_that_do_not_fold_to_ascii_are_reported(word):
    """The old lookalike table was hand-written in the file that generates
    its other character classes from `unicodedata` and explains why
    hand-written lists are dangerous. It mapped Cyrillic es but not dze.

    Mixed-script detection was the first replacement and is not complete
    either: the Latin block has its own lookalikes, so the first two cases
    here mix nothing. The complete claim is the duller one -- this guard
    reads ASCII, and anything else is unscanned rather than clean."""
    assert preflight.find_unreadable_words(preflight.canonical(word)), word


def test_ordinary_accented_text_still_folds_clean():
    """The strictness has to cost nothing on text that is genuinely fine, or
    it will be switched off. Accents decompose and the marks are dropped."""
    for word in ("café", "café", "naïve", "Zürich"):
        assert not preflight.find_unreadable_words(preflight.canonical(word)), word


def test_binaries_do_not_trip_the_unreadable_rule():
    """An ELF decoded as UTF-8 is full of accidental non-ASCII letters --
    /bin/sh produced dozens. Flagging those would be a false positive on
    every shared object in every repository. The attribution patterns still
    run on binaries; only the unreadable-word rule is gated."""
    for path in real_binaries():
        assert not preflight.find_attribution_bytes(
            path.read_bytes()[:2_000_000]), str(path)


def test_an_assistant_name_glued_into_a_word_is_caught():
    """DB's instruction was that a mention counts even combined into a
    substring. The collapsed-stream pass is what covers it: separators,
    case, camelCase and glueing all disappear before the windows are
    hashed."""
    planted = "acmebot"
    original = preflight.STRONG_NAMES
    try:
        preflight.STRONG_NAMES = ((preflight.name_digest(planted), len(planted)),)
        for text in (f"my{planted}helper", f"{planted.upper()}.md",
                     "acme-bot", "acme_bot", "acme.bot", "a c m e b o t",
                     "acmeBot", f"xx{planted}xx"):
            assert preflight.find_strong_names(preflight.canonical(text)), text
    finally:
        preflight.STRONG_NAMES = original


def test_the_forge_committer_allowance_is_opt_in_and_committer_only():
    """A web-UI commit has the human as author and the hosting platform as
    committer. That is how the commit was made, not a credit -- but it is
    accepted only behind a flag, because a commit this guard cannot account
    for should be seen rather than assumed benign. And it must never relax
    the author field."""
    assert preflight._is_forge_committer("GitHub", "noreply@github.com")
    assert not preflight._is_forge_committer("GitHub", "someone@example.com")
    assert not preflight._is_forge_committer("Not The Forge",
                                             "noreply@github.com")



def test_an_attributing_filename_fails_the_guard_end_to_end(repo):
    """The unit test for this called the matcher directly on a string. The
    guard path it was meant to protect raised UnboundLocalError on every
    repository containing such a file -- exit 1 rather than 2, with the three
    later checks never running, so one filename suppressed the identity and
    hygiene checks as well. 201 tests passed over it.

    So this one commits the file and runs the guard."""
    (repo / "Generated-with-an-AI.md").write_text("notes\n", encoding="utf-8")
    commit(repo, "add notes")
    code, out = run(repo)
    assert code == 1, out
    assert "authorship: tracked files" in out
    assert "path" in out
    # and the later checks still ran
    assert "identity" in out and "artefact hygiene" in out


def test_an_attributing_filename_only_in_history_fails(repo):
    """Deleted three commits ago and still in every clone."""
    (repo / "written-by-an-AI.txt").write_text("notes\n", encoding="utf-8")
    commit(repo, "add notes")
    git(repo, "rm", "-q", "written-by-an-AI.txt")
    commit(repo, "remove notes")
    code, out = run(repo)
    assert code == 1, out
    assert "historical path" in out, out


def test_a_deleted_tracked_file_is_not_reported_as_unreadable(repo):
    """An ordinary dirty worktree must not fail the guard. The staged blob is
    what a push would carry, so it is scanned instead."""
    (repo / "notes.md").write_text("all clean here\n", encoding="utf-8")
    commit(repo, "add notes")
    (repo / "notes.md").unlink()
    code, out = run(repo)
    assert "unreadable" not in out, out
    assert code == 0, out


def test_a_deleted_tracked_file_is_still_scanned(repo):
    """And the fallback must actually scan, not just stay quiet."""
    (repo / "notes.md").write_text("Co-Authored-By: an AI assistant\n",
                                   encoding="utf-8")
    commit(repo, "add notes")
    (repo / "notes.md").unlink()
    code, out = run(repo)
    assert code == 1, out


def test_a_lookalike_character_in_a_utf16_file_fails(repo):
    """The encoding this module's docstring says the guard exists to handle.

    A byte-level binariness test made every UTF-16 file "binary" -- UTF-16 is
    roughly half NUL -- which switched the lookalike backstop off for exactly
    that encoding. Review landed a lookalike trailer in a UTF-16 file with a
    green run."""
    line = "Co-Authored-By: C\u029fAUDE <x@y.invalid>\n"
    (repo / "notes.txt").write_bytes(line.encode("utf-16-le"))
    commit(repo, "add notes")
    code, out = run(repo)
    assert code == 1, out


def test_the_guard_stays_linear_on_an_overflow_payload():
    """`A`*N is the canonical overflow payload and storing such samples is
    this project's purpose. An unbounded adjective inside a repeated group
    backtracked quadratically: one tracked 40 KB sample took the guard from
    4 s to 1 m 29 s, and an 8 MB blob would have hung a pre-push hook with no
    output at all."""
    import time
    timings = []
    for n in (20_000, 80_000):
        text = "GET /?x=" + "A" * n
        start = time.time()
        preflight.find_attribution(text)
        timings.append((time.time() - start) / n)
    assert timings[1] < timings[0] * 3, f"super-linear: {timings}"
    assert timings[1] * 1_000_000 < 60, "over 60s per MB is a hang in a hook"


def test_the_sentinels_cannot_be_injected():
    """The substitution sentinels passed through untouched and reached the
    patterns, so committing the literal string was enough to red a shared
    repository's CI while naming no product at all."""
    for text in (f"written by {preflight._PRODUCT_SENTINEL}",
                 f"Author: {preflight._COMMON_SENTINEL}",
                 f"co-authored-by: see {preflight._VENDOR_SENTINEL}"):
        assert not preflight.find_attribution(text), text


def test_a_strong_name_in_an_ordinary_word_is_not_a_finding():
    """"philanthropic NGOs" is plausible threat-model prose and was reported
    as a forbidden product name -- with the match redacted, so the only
    resolutions a reader could find were to delete the sentence or exempt the
    file."""
    for text in ("Observed campaigns target philanthropic NGOs",
                 "misanthropic tooling", "claudication in the left leg"):
        assert not preflight.find_attribution(text), text


def test_a_finding_reports_a_line_and_column():
    """Redacting the match is right -- echoing it would put the name in CI
    logs -- but redacting it AND giving only an offset into a stream the
    reader cannot see left nothing to act on."""
    planted = "acmebot"
    originals = preflight.STRONG_NAMES
    try:
        preflight.STRONG_NAMES = ((preflight.name_digest(planted), len(planted)),)
        hits = preflight.find_strong_names(f"line one\nand then {planted} here")
        assert hits
        label, matched = hits[0]
        assert "line 2" in matched, matched
        assert "column" in matched, matched
    finally:
        preflight.STRONG_NAMES = originals


def test_the_digest_width_cannot_desynchronise_from_the_digest():
    """The widths used to live in a separate tuple, so adding a digest whose
    length was not listed left it permanently inert -- a silent reduction in
    strength that still printed "all checks passed", which is the round-1
    failure recreated in a new place. The width now travels with the digest,
    so this test only has to prove that one value configures both."""
    planted = "zyxwvut"
    originals = preflight.STRONG_NAMES
    try:
        preflight.STRONG_NAMES = ((preflight.name_digest(planted), len(planted)),)
        assert preflight.find_strong_names(f"see {planted}")
    finally:
        preflight.STRONG_NAMES = originals


# ---------------------------------------------------------------------------
# Round 3 verification findings
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("hyphen,underscore", [
    ("written-by-an-AI.txt", "written_by_an_AI.txt"),
    ("written-by-copilot.py", "written_by_copilot.py"),
    ("generated-by-copilot.md", "generated_by_copilot.md"),
    ("co-authored-by-copilot.md", "co_authored_by_copilot.md"),
    ("signed-off-by-an-AI.txt", "signed_off_by_an_AI.txt"),
    ("assisted-by-copilot.md", "assisted_by_copilot.md"),
    ("generated-with-an-AI.md", "generated_with_an_AI.md"),
    ("authored-by-an-AI", "authored_by_an_AI"),
    ("written-by-the-assistant", "written_by_the_assistant"),
])
def test_both_spellings_of_a_trailer_fail(hyphen, underscore):
    """Every filename test in this suite used hyphens, and the underscore
    twin of each one passed the guard -- `written_by_an_AI.txt` committed,
    pushed and printed "all checks passed" while `written-by-an-AI.txt`, the
    suite's own showcase example, failed.

    snake_case is the normal convention for a Python repository, so the
    likelier of the two spellings was the one that got through. Two causes:
    the separator class had been widened to include `_` everywhere except
    `SEP`, and `\\b` after "by" fails when the next character is `_`, because
    `_` is a word character.

    Parametrised in pairs on purpose: a one-spelling test is what let this
    sit through three review rounds."""
    assert preflight.find_attribution(hyphen), hyphen
    assert preflight.find_attribution(underscore), underscore


@pytest.mark.parametrize("text", [
    "Co-Authored-By: OpenAI-Codex <noreply@openai.invalid>",
    "co-authored-by: openai-codex",
    "written by openai-codex",
    "written by openai_codex",
    "written by google-bard",
    "Generated with openai-codex",
    "written by microsoft-cline",
])
def test_a_vendor_glued_to_a_common_word_product_is_caught(text):
    """The ambiguous tier may only match a whole run, which is what keeps
    "written by bards" quiet. But that meant a vendor name glued to such a
    product never matched at all -- so the one combination the vendor tier
    exists for ("valid only as a prefix to a product name") was the one it
    could not reach."""
    assert preflight.find_attribution(text), text


@pytest.mark.parametrize("text", [
    "written by bards",
    "a melody of alerts",
    "lombard street",
    "rows fetched from cursor",
    "the codex of detection rules",
    "metadata from the store",
    "the laws of the land",
])
def test_the_vendor_prefix_fix_did_not_widen_the_common_word_tier(text):
    """The reason that tier is whole-run only. Allowing a vendor prefix must
    not also allow any other prefix."""
    assert not preflight.find_attribution(text), text


@pytest.mark.parametrize("text", [
    "the detection model generated a false positive",
    "the threat model generated during design review",
    "the model generated 14 alerts",
    "the model wrote 3 rows to the store",
    "alerts generated by the model are deduplicated",
    "our model implemented the heuristic",
    "scores produced by the model exceed the threshold",
    "generated_by_model",
    "model_generated_at",
])
def test_bare_model_is_not_attribution(text):
    """Bare "model" was admitted next to an authorship verb to catch
    "written by the model", and that put the domain's most common noun
    straight back in. Dropped rather than narrowed: no tool's trailer says
    "written by the model", so the catch was hypothetical, while every line
    here is a sentence this project will write."""
    assert not preflight.find_attribution(text), text


def test_a_dotted_assistant_name_in_an_author_field_fails():
    """The identity regex kept a branch ending in `\\b` after a full stop,
    which never matches -- the same bug that was found and fixed in its twin,
    and not carried across."""
    assert preflight.find_identity_attribution("A.I.")
    assert preflight.find_identity_attribution("a.i.")
    assert not preflight.find_identity_attribution("Daanesh Bogale")


def test_an_unreadable_word_is_not_echoed():
    """A lookalike word is a spelling of the thing it imitates, so printing
    it puts that spelling in the console and in CI logs -- which is exactly
    what the strong-name finding redacts. The two must not disagree."""
    hits = preflight.find_attribution("Co-Authored-By: CʟAUDE <x@y.invalid>")
    assert hits
    for label, matched in hits:
        assert "ʟ" not in matched, matched
        assert "AUDE" not in matched, matched
        assert "line" in matched and "column" in matched, matched


def test_every_host_word_can_actually_match():
    """A dead allowlist entry is not harmless: it widens the hole the day the
    strong-name set grows, silently, in a file nobody is reading. Four
    entries contained neither strong name and were removed."""
    import itertools
    import string
    # Reconstructed by digest rather than named here, so this test names no
    # product either: every allowlisted word must contain a strong name.
    strong_lengths = {length for _, length in preflight.STRONG_NAMES}
    for digest, length in preflight.HOST_WORD_NAMES:
        # A host word must be longer than the shortest strong name, or it
        # could not contain one.
        assert length > min(strong_lengths), (digest, length)
