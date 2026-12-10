# Decisions log

Date · decision · reason · who agreed · what informed it.

---

### 2026-12-09 — Adopt the Project Loop across all three repos
**Who:** DB · **Informed by:** the Sepsis_Study T1 handoff note
Work on this project had been running without a review step or a written
record of why choices were made. The loop supplies both, and its three-agent
review is the part this project did not have.

### 2026-12-09 — Order: process → sensors → performance → vulnerabilities
**Who:** DB
Process first so everything after it is logged and reviewed. Vulnerabilities
last, on a fresh scan, because the first scan predates the changes the other
phases will make.

### 2026-12-09 — Delivery by local clone plus `git bundle`
**Who:** DB · **Informed by:** all three clones failing with
`could not read Username for 'https://github.com'`
The assistant has no GitHub credentials and no connector. §6.5 of the handoff
note anticipates this. DB pushes and merges, which preserves the rule that DB
decides merges anyway.

### 2026-12-09 — DB installs Rust; the assistant drives the build/fix cycle
**Who:** DB
`socd` has never compiled. `rustup.rs` is unreachable from the assistant's
environment, so the only route to a verified crate is DB running `cargo` and
pasting the output.

### 2026-12-09 — Vulnerabilities get documented triage, not blanket silencing
**Who:** DB
Several findings in the first scan look like false positives — a "path
traversal" on a CLI-supplied rule-pack path, a "generic API key" in a simulator
that generates fake tokens. Fixing those would mean defensive code for
impossible attacks. Each finding will be fixed or justified in writing with its
scanner ID.

### 2026-12-09 — The authorship scrub becomes an executable guard
**Who:** assistant, within the latitude of §8 ("fill in the project-specific
parts")
The pasted `grep` reads the working tree, which contradicts the same document's
"deleted isn't gone" lesson. `scripts/preflight.py` walks full history instead.
Exempt paths are listed exactly, never by wildcard, because the files that
define the forbidden phrases necessarily contain them.

## The T1 handoff bundle is kept on disk and out of git (2026-12-09)

**Decision.** `docs/handoff/` stays in the project folder and is gitignored.

**Why.** It is a patch of the pre-de-branding source: 214 product-name
mentions in the patch, 11 more across its companion files. Tracking it would
reintroduce, in one file, everything the pre-push guard exists to exclude —
and the guard caught it on the first run after the folder was added.

**Why keep it at all.** It is the only record of the state T1 was handed over
in, and the circumstances are worth remembering: the repositories had been
made private, which removed read access rather than granting write access, so
the work could not be pushed at all.

**Consequence worth noting.** A patch handed over out-of-band bypasses the
guard entirely, because the guard governs a tree and a tree is not what was
delivered. Anything leaving this project as a diff rather than a commit needs
checking separately.
