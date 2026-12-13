"""The one place the version is written down.

`pyproject.toml` reads this module through `[tool.setuptools.dynamic]`
(`version = {attr = "soc_core.version.__version__"}`), and the code reads it
by importing it. There is no second copy to drift from this one, which is
the only reason a `--version` flag is worth having: a flag that reports a
number maintained separately from the one in the metadata reports the wrong
number eventually, and nobody notices because both look plausible.

Kept in its own module, with no imports, for two reasons. Setuptools reads
an `attr:` version statically when it can -- a literal assignment in a
module that imports nothing is the shape it can read without executing the
package -- and anything that needs the version (a CLI's `--version`, a test)
can import it without pulling in the store, Flask or the OCSF builders.

Why 0.4.0
---------

0.1.0 was the number this started at and never left; it was wrong by the end
of the first week and wronger every week after. 0.4.0 is not a guess at
significance, it is the project's own milestone count: the roadmap in
README.md and the per-week plans (WEEK1_PLAN.md, WEEK3_PLAN.md,
WEEK4_PLAN.md) divide the work into four weeks, and all four have landed in
the tree. Week 4 landed with a hole in it -- `socd` has never been compiled
-- so the minor number says "the fourth milestone's work is here", not "the
fourth milestone is proven". The changelog says which parts are which.

This is the first version with a tag behind it. Everything before it was
`0.1.0` on 22 commits, so there is no release history to be consistent with
and nothing is being renumbered.

What pre-1.0 means here, concretely
-----------------------------------

Under SemVer a 0.y.z version makes no compatibility promise at all, and this
project should not pretend otherwise: the store schema, the dashboard's JSON
routes, the ingest wire format and the Sigma rule dialect are all still
moving, and several of them moved in the last week. So:

  * **A minor bump (0.4 -> 0.5) may break anything.** Pin an exact version if
    you depend on this; `>=0.4,<0.5` is the widest range that means anything.
  * **Patch bumps (0.4.0 -> 0.4.1) are fixes only** -- no route, column,
    field or flag added or removed.
  * **The interfaces that other code already depends on carry their own
    version numbers and are not covered by this one.** `SCHEMA_VERSION` in
    the store, `PROTOCOL_VERSION` in `soc_core.ingest.protocol`, and
    `rulepack_version` in the compiled rule pack each change on their own
    schedule, because a Rust collector built against protocol 1 needs to
    know about protocol 2 regardless of what the Python package calls
    itself. `OCSF_VERSION` likewise tracks upstream OCSF, not this project.

1.0.0 is withheld deliberately, and the conditions for it are checkable
rather than a feeling: `socd` compiles and the parity tests run instead of
skipping; the store schema survives a release without a migration; and the
dashboard has an authentication story that works in a browser rather than
only behind a header-injecting proxy. None of the three is true today.
"""

__version__ = "0.4.0"
