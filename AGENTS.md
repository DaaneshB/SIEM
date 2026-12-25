# AGENTS.md — working agreement for this repo

Read this first. The long form is [`PROJECT_LOOP.md`](PROJECT_LOOP.md).

---

## Working loop (human in the loop)

- DB gives jobs. Jobs marked **RELEVANT** go through the full loop; others get
  guidance or small changes.
- Before starting, ask clarifying questions (goal, done, constraints,
  environment, decisions only DB can make). Record answers in §Decisions below.
- RELEVANT jobs:
  1. Agent 1 writes `docs/plans/T<n>_plan.md`, then builds on a branch.
  2. Agent 2 (independent) reviews plan and code.
  3. Agent 3 (independent) reviews and tests in a scratch copy, safe data only.
  4. Fix and repeat, **max 3 rounds**, then bring open issues to DB.
- **Never credit the assistant anywhere.** Never write: `Co-Authored-By:`
  trailers; "Generated with …" footers; the assistant as git author or
  committer; prose such as "drafted by / made by / created by an AI" or
  "the assistant's suggestion". Commits use DB's identity.
  **Keep:** rules *about* the assistant ("no data ever reaches the assistant")
  and the filename `AGENTS.md` — instructions, not credit.
  Enforced by `scripts/preflight.py`, which exempts this file by exact path so
  the rule can state itself. The exemption is recorded in
  `docs/decisions_log.md` along with its trade-off.
- **Ask DB for every commit message** before committing or posting a PR. Use
  DB's words verbatim. DB decides merges.
- After each RELEVANT job, update `relevant_log.md`, `running_timeline.md` and
  `lessons_learned.md`.
- Run `python scripts/preflight.py` before every push.

## Hard rules

1. Neither sensor may gain a hard dependency on the SIEM. `IPS` and `CLI_lab`
   run with `soc_core` uninstalled and nothing on the ingest socket.
2. Compiled artefacts are generated, never hand-edited —
   `IPS/Configurations/rules.json`, `CLI_lab/labctl/generated_signatures.py`,
   `socd/rulepack.json` all come from `rules/*.yml`.
3. No unverified claim ships as verified. `socd` has never compiled, and every
   document that mentions it says so.
4. Severity is a property of the attack class, not of a signature.
5. The dashboard is read-only; nothing in it may mutate anything.
6. Listeners bind `127.0.0.1` only.
7. Safe data for tests: `samples/*`, the generators, RFC 5737 addresses. Never
   a real capture or a store with real traffic.

## Repository map

| Repo | Role | Access |
|---|---|---|
| `SIEM` (this) | Schema, rules, store, dashboard, Rust collector | local clone on Desktop |
| `IPS` | Signature IPS sensor | private; assistant has no access |
| `CLI_lab` | `labctl` lab range + web telemetry | private; assistant has no access |

The assistant has **no GitHub credentials**. Work is delivered as a branch plus
a `git bundle`; DB pushes and merges. See `PROJECT_LOOP.md` §7.

## Commands

```bash
pip install -e ".[dev,detect,dashboard]"
pytest -q                                  # parity tests skip until socd builds
python scripts/preflight.py                # pre-push guard
soc-sigma validate && soc-sigma test       # rule set
soc-sigma falsepositives --corpus samples/benign.log
soc-sigma compile --target socd --out socd/rulepack.json
soc-dashboard                              # http://127.0.0.1:5100
cd socd && cargo build                     # NOT YET VERIFIED
```

---

## Decisions

Recorded the day they are made. Full history in `docs/decisions_log.md`.

| Date | Decision | Who |
|---|---|---|
| 2026-12-09 | Adopt the Project Loop across all three repos | DB |
| 2026-12-09 | Order of work: process → sensor improvements → performance → vulnerability triage | DB |
| 2026-12-09 | Delivery by local clone + `git bundle`; DB pushes and merges | DB |
| 2026-12-09 | DB installs the Rust toolchain; assistant drives the build/fix cycle | DB |
| 2026-12-09 | Vulnerabilities get honest triage with documented justifications, not blanket silencing | DB |
| 2026-12-09 | Vulnerability phase waits for a fresh scan from DB | DB |

### Open questions for DB

- [ ] Clone `IPS` and `CLI_lab` next to `SIEM` on the Desktop so the sensor
      work can be verified rather than patched blind.
- [ ] Install Rust (`winget install Rustlang.Rustup`) and run `cargo build` in
      `socd/`, pasting the output back.
- [ ] Delete the stale `SIEM\.git\index.lock` — git writes in that checkout
      fail until it is gone. (The assistant cannot delete files there.)
- [ ] Confirm whether `IPS` / `CLI_lab` changed upstream since 2026-09-17; the
      assistant's copies are from that date.

---

## Progress log

### 2026-12-09
- Adopted the Project Loop. T1 on branch `t1-project-loop`.
- Built `scripts/preflight.py`: the §5 authorship scrub and §6 checklist as an
  executable guard that walks full history rather than the working tree.
- Discovered all three repos are unreachable (private, no credentials) and the
  Desktop checkout's git is wedged by a stale `index.lock`.
- Ran the full loop on T1: Agent 2 (REJECT), Agent 3 (FAIL), Agent 3 round 2
  (FAIL), Agent 3 round 3 (PASS WITH CHANGES). 18 ways to produce a false
  "all checks passed" found and closed; 157 guard tests, 353 total, all
  deterministic. Rounds used: 3 of 3, nothing blocking left.
- **Waiting on DB:** the commit message (step 7 — the assistant does not write
  it), then the push. Four blockers below gate phases P2-P4.

## Platform support: Windows and Linux, both, every time

Both are first-class. Neither is "the other one".

This is written down because a single-platform suite passed green while five
tests were POSIX-only and one real bypass sat in the guard. The POSIX-only
tests are the cheaper half; the bypass is the reason this is a rule.

**When writing a test, do not reach for the filesystem or the shell to set up
a condition the code can be given directly.** Most of the five failures were
tests that built a fixture out of OS behaviour:

| Don't | Do |
|---|---|
| `#!/bin/sh` file named `git` | `git.bat` on `os.name == "nt"`, shell script otherwise |
| `f"{dir}:{os.environ['PATH']}"` | `str(dir) + os.pathsep + os.environ["PATH"]` |
| `env={"PATH": "/usr/bin:/bin", ...}` | `env={**os.environ, ...}` — a replaced environment leaves Windows unable to start Python |
| Write a file named `"AGENTS.md "` | `git hash-object` + `git update-index` — Win32 strips trailing spaces, but a repo from elsewhere still carries that path |
| `("/bin/sh", "/usr/bin/git")` guarded by `.exists()` | `sys.executable` plus whatever else is present — the guarded version passed on Windows by iterating an empty list |
| `"/tmp/x.db"` | `tmp_path / "x.db"` |

A test that skips on a platform must say so. A test that passes by doing
nothing is worse than one that fails.

**Derive from the running interpreter, not from its output at authoring
time.** The character classes in `scripts/preflight.py` were generated from
`unicodedata` once and pasted in. On a newer Python they silently stopped
covering 9 format and 62 combining code points, every one usable to break a
word so the attribution patterns miss it. "Generated from data" has to mean
generated *now*. The full scan costs about a tenth of a second.

**CI runs the matrix**, so this is enforced rather than remembered:
`.github/workflows/ci.yml` runs the suite on `ubuntu-latest` and
`windows-latest` across Python 3.10 and 3.14, the guard on both platforms,
and `labctl` on both, and checks that both sensors still match `rules/`
(`tests/test_contract.py`). The IPS has a CI of its own. `fail-fast` is off on purpose: which cells
fail is the information.
