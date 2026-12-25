# Project Loop — how this repo is worked on

A human-in-the-loop process for running this project with an AI assistant.
Adapted from the handoff note first used on Sepsis_Study (T1, Dec 2026); §8 of
that note says to fill in the project-specific parts, and §3–§6 below are those
parts.

The short version lives in [`AGENTS.md`](AGENTS.md), which the assistant reads
first. This file is the long version and the reasoning.

---

## 1. The loop

| # | Step | Who | Output |
|---|---|---|---|
| 1 | Give a job; mark it **RELEVANT** if it goes through the full loop | DB | A task |
| 2 | Ask questions until scope, constraints and "done" are clear | Assistant → DB | Answers in `AGENTS.md` §Decisions |
| 3 | Write a plan, then the code, on a branch | Agent 1 | `docs/plans/T<n>_plan.md` + branch |
| 4 | Independent review of plan and code | Agent 2 | Verdict + blocking / should-fix / nice-to-have |
| 5 | Independent review **and tests** in a scratch copy | Agent 3 | Verdict + test evidence |
| 6 | Fix findings, re-review. **Max 3 rounds.** Scrub authorship | Agent 1 | Clean branch |
| 7 | Ask DB for the commit message and author identity | Assistant → DB | DB's words, verbatim |
| 8 | Commit, push, open the PR. **DB decides the merge** | Assistant / DB | PR link |
| 9 | Update the four living documents | Assistant | Updated docs |

Jobs not marked RELEVANT skip steps 4–6, and still follow 7–9 if anything is
committed.

## 2. Roles

| Role | Does | Never does |
|---|---|---|
| **DB (human in the loop)** | Gives jobs, answers questions, approves plans, writes commit messages, decides merges, makes account and permission changes | — |
| **Agent 1 (author)** | Asks, plans, builds, fixes, keeps the logs | Writes DB's commit messages; merges; credits itself |
| **Agent 2 (reviewer)** | Reads plan and code cold; reports mistakes and improvements | Edits the files under review |
| **Agent 3 (reviewer + tester)** | Copies the work to a scratch folder, runs tests, tries to break it | Touches the original files or any real data |

Agents 2 and 3 are **independent**: they did not write the work and they get
the plan and the files, not the author's reasoning. Their reports are input to
weigh, not approval.

---

## 3. This project's hard rules

Filled in per §8 of the handoff note.

1. **Three repositories, one process.** `SIEM` (this one), `IPS` and `CLI_lab`.
   A change that spans them is still one task with one plan.
2. **Neither sensor may gain a hard dependency on the SIEM.** `IPS` and
   `CLI_lab` must run with `soc_core` uninstalled and nothing listening on the
   ingest socket. Enforced by tests inside each sensor's own suite.
3. **Compiled artefacts are generated, never hand-edited.**
   `IPS/Configurations/rules.json`, `CLI_lab/labctl/generated_signatures.py`
   and `socd/rulepack.json` all come from `rules/*.yml` via `soc-sigma compile`.
   CI fails on drift.
4. **No unverified claim ships as a verified one.** `socd` has never compiled;
   that is stated at the top of its README, in `WEEK4_PLAN.md` and in
   `RECAP.md`. Any similar gap gets the same treatment.
5. **Severity is a property of the attack class**, not of an individual
   signature (`soc_core/taxonomy.py`). Deviating needs a recorded decision.
6. **The dashboard is read-only.** No route may mutate anything; a console that
   renders live attack payloads must not also be a control plane.
7. **Never credit the assistant.** See §5.

## 4. What "safe data" means here

Agent 3 tests on fake data only. For this project that means:

- **Allowed:** `samples/benign.log`, `samples/access.log`,
  `samples/ips_events.log`, anything from `tools/benign_traffic_generator.py`
  labctl's traffic simulator or the IPS's `demo/traffic.pcap`, and throwaway
  SQLite stores under a scratch directory.
- **Allowed addresses:** documentation ranges only — `192.0.2.0/24`,
  `198.51.100.0/24`, `203.0.113.0/24` (RFC 5737), `2001:db8::/32` (RFC 3849),
  `3fff::/20` (RFC 9637) — plus `127.0.0.1`, except in a stored capture.
- **Never:** real capture files, a store carrying traffic from a real network,
  real credentials of any kind, or the user's own `soc_events.db`.
- **Never:** binding a listener to anything but `127.0.0.1`. The ingest
  listener accepts attacker-controlled payloads by design.

## 5. Authorship

Nothing in any repo, commit or PR says the assistant wrote it.

**Never written:** `Co-Authored-By:` trailers; "Generated with …" footers; the
assistant as git author or committer; prose such as "drafted by / made by /
created by an AI" or "the assistant's suggestion".

**Kept:** rules *about* the assistant ("no data ever reaches the assistant")
and the filename `AGENTS.md`. Those are instructions, not credit.

This is checked by `scripts/preflight.py`, not by hand. The pasted one-liner in
the original note reads the working tree, and the first run's own lesson was
that deleted files survive in history — so the guard walks every blob in every
commit, every commit message, and both the author and committer fields.

## 6. Before every push

```bash
python scripts/preflight.py          # all checks
python scripts/preflight.py --quick  # authorship, identity, hygiene only
```

| Automated | Still yours |
|---|---|
| authorship: working tree, full history, commit messages | repo visibility is what you intend |
| author **and** committer identity on every commit | `git diff --cached --name-only` shows only what you meant |
| tracked-artefact hygiene (`.db`, keys, stray logs, captures unless every address is a documentation one) | the commit message |
| compiled-artefact drift | the merge decision |
| `pytest`, `soc-sigma validate / test / falsepositives` | |

The guard deliberately has no `--fix` for the authorship checks. Something that
silently rewrites history hides what it found.

## 7. Delivery, while the assistant has no repo access

The three repos are private and the assistant has no GitHub credentials, so it
cannot push or open PRs. §6.5 of the handoff note anticipates this:

1. The assistant works on a branch in a local clone.
2. It runs the loop and the preflight.
3. It writes `git bundle` files plus a one-line `git fetch` command per repo.
4. **DB pushes and opens the PR. DB merges.**

A bundle is a single file containing the branch and its history; fetching from
one is identical to fetching from a remote.

## 8. The four living documents

| File | Answers | Updated |
|---|---|---|
| `AGENTS.md` | How does the assistant work here? What is decided? Where are we? | Every session and every decision |
| `running_timeline.md` | Gap analysis: where are we vs. done? On plan? | Weekly, and after every RELEVANT task |
| `relevant_log.md` | What changed, why, how it was reviewed and tested | After every RELEVANT task |
| `lessons_learned.md` | What did this teach DB? | After every RELEVANT task, and whenever something surprises |

Plus `docs/decisions_log.md` for decisions with date, reason and who agreed.

## 9. Review prompts

**Agent 2**
> You are AGENT 2, an independent reviewer. You did not write this. Review the
> PLAN at `<path>` and the CODE at `<paths>` for mistakes and improvements.
> Report only; do not modify files. Probe in a scratch copy and clean up.
> Context: `<goal, hard rules from §3>`. Focus on: correctness, edge cases,
> security, consistency with the stated rules, test quality, plan gaps.
> Output: VERDICT (APPROVE / APPROVE WITH CHANGES / REJECT); BLOCKING
> (file:line, problem, fix); SHOULD FIX; NICE TO HAVE; commands run.

**Agent 3**
> You are AGENT 3, an independent reviewer and tester. Copy `<repo>` to a
> scratch folder and test there; never modify the original; use only the safe
> data defined in §4. Test plan: run the full suite; check the plan's
> acceptance criteria; plant failures and confirm they are caught; run the
> tooling end to end; try to find bypasses. Output: VERDICT (PASS / PASS WITH
> CHANGES / FAIL); TEST RESULTS with evidence; BLOCKING; SHOULD FIX; NICE TO
> HAVE; confirm cleanup.

Rounds 2 and 3 get the change list only, sent to the same agent so it keeps
its earlier context.

---

## 10. Lessons carried in from the first run

Recorded so they are not re-learned:

- **Check repo visibility and assistant access first.** Making a repo private
  does not grant the assistant access; it removes what it had. This project hit
  exactly that — all three repos went private and every clone now fails.
- **Independent reviewers find real bugs**, including self-tests that only pass
  on the author's machine.
- **Agent 3 finds bypasses by trying them.** Renamed and non-ASCII filenames
  slipped past a history scan that looked correct. Those are now tests.
- **Deleted isn't gone.** Checks scan every commit, not the final tree.
- **Dogfood your own rules.** This repo's guard runs against this repo, and the
  files that must quote the forbidden phrases are exempted by exact path —
  never by wildcard.
- **Ask small, verifiable questions.** A counts-only query confirms access
  without exposing anything.
- **Shared files change under you.** Check a file's state before overwriting,
  and the human's latest message wins any conflict.
