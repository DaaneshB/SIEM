#!/usr/bin/env python3
"""Pre-push guard: the checklist from PROJECT_LOOP.md, as something that runs.

The handoff note gives the authorship scrub as shell commands to paste by hand
and the pre-push checklist as tick-boxes. Both are correct and neither
executes. The first run's own lessons say why that is not enough:

  * "Deleted isn't gone" -- a file removed in a later commit still lives in
    history, so a check that reads the working tree passes while the repo still
    carries the thing the rule was written to stop.
  * "Agent 3 found bypasses by actually trying them" -- renamed and non-ASCII
    filenames slipped past a history scan that looked correct.

So this is a guard, not a reminder. Python rather than bash because the human
runs Windows, and a guard that works on one platform is skipped on the other.

    python scripts/preflight.py                 # all checks
    python scripts/preflight.py --quick         # skip the slow project checks
    python scripts/preflight.py --json          # machine-readable, for CI

Exit 0 = pass. Exit 1 = a check failed. Exit 2 = the guard could not run (git
missing, a git command failed, not a repository). Exit 2 is deliberately
distinct: "I could not check" must never read as "there is nothing wrong".
"""
from __future__ import annotations

import argparse
import json
import os
import hashlib
import ipaddress
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

# ---------------------------------------------------------------------------
# What counts as crediting an assistant
# ---------------------------------------------------------------------------
#
# Rules *about* an assistant are allowed and expected -- "no data ever reaches
# the assistant" is an instruction, not a credit -- and so is the filename
# AGENTS.md. Only attribution is forbidden.
#
# The brief is "an AI assistant", not one vendor, so the token list covers the
# common ones. A repo that only ever bans one name has a guard that stops
# working the day someone uses a different tool.

# ---------------------------------------------------------------------------
# Product names, without naming any product
# ---------------------------------------------------------------------------
#
# This repository is public and the rule it enforces is that no assistant is
# credited anywhere in it -- which has to include this file.
#
# An earlier version moved the names into an untracked `.preflight-names`, on
# the reasoning that a name in a tracked file is itself a mention. Independent
# review showed why that was the wrong shape: an untracked file cannot exist
# in a fresh clone, and `actions/checkout` cannot produce one either, so the
# CI job that actually gates the push matched a reduced set on every run --
# and printed "all checks passed" while doing it. The guard's strength
# depended on a file that the clone could not contain, which is to say it was
# weakest in exactly the places it was relied on.
#
# So the names are tracked, as salted digests of their letters. The digests
# are the enforcement; no name appears in this repository in any form,
# including as a substring of a longer word.
#
# What this does NOT claim: the digests are not secret. The set of assistant
# product names is short and public, so anyone who wants the plaintext can
# recover it with a dictionary in seconds. That is fine -- secrecy was never
# the requirement. The requirement is that the repository contains no mention
# and that the guard is byte-identical in every clone. Claiming more than that
# would be the more dishonest of the two designs.
NAME_SALT = b"soc-preflight-attribution-v1"

_DIGEST_BYTES = 8


def name_digest(token: str) -> str:
    """Digest of one lowercased, alphanumeric-only name token."""
    return hashlib.blake2b(
        NAME_SALT + token.encode("utf-8"), digest_size=_DIGEST_BYTES
    ).hexdigest()


#: Each tier is a tuple of (digest, letter-count) pairs. The length travels
#: WITH the digest and nothing is maintained beside it.
#:
#: An earlier revision kept the widths in a separate `STRONG_NAME_LENGTHS`
#: tuple, and review caught what that meant: adding a digest whose length was
#: not in the tuple left it permanently inert, with no runtime assertion and
#: no test to notice -- a silent reduction in strength that still printed
#: "all checks passed". That is precisely the round-1 failure recreated in a
#: new place, which is the useful lesson: the failure mode was never the
#: untracked file, it was having the guard's strength depend on two things
#: agreeing.

#: Names with no other meaning in this repository. A bare occurrence anywhere
#: -- prose, identifier, filename, commit message, author field -- is a
#: violation on its own; no attribution verb is required.
STRONG_NAMES: tuple[tuple[str, int], ...] = (
    ("5763346f4f9ad5da", 6),
    ("7ee43eafb8b7f658", 9),
)

#: Competing products whose names are not ordinary English words.
UNAMBIGUOUS_NAMES: tuple[tuple[str, int], ...] = (
    ("010aa01d120bee6f", 7), ("ee9cb57cb5970f77", 7),
    ("bd4b6d8940fd4788", 3), ("46cc94259b6109e7", 6),
    ("3e5b8a807097a823", 5), ("e051ef478ef7dfa5", 5),
    ("24e05e408735d9ca", 8), ("f49443e68181fc5c", 7),
    ("cfb6c5f8fd980352", 7), ("9a2a63fae423dda5", 6),
    ("ed812866c927fac9", 7), ("ecca85582cd9efa8", 8),
    ("894bc4ef82c981b7", 4), ("acb2a49300f0243f", 4),
)

#: Competing products whose names are also ordinary English words. This repo
#: iterates database cursors and keeps a codex of rules, so these are held to
#: the stronger constructions and excluded from the loose "by/from <name>"
#: pattern. Not theoretical: folded in with the rest, "rows fetched from
#: cursor" was reported as an attribution, and a guard that flags a line like
#: that gets switched off -- after which it catches nothing at all.
AMBIGUOUS_NAMES: tuple[tuple[str, int], ...] = (
    ("9b4fabdef1ff1e78", 6), ("f581ffbd243df604", 5),
    ("cca877a99e28c49f", 4), ("f7cf5624fefba8be", 4),
    ("0ec1dd43f43e5a3f", 5), ("303c505f3f11489e", 5),
)

#: Vendor words, valid only as a prefix to a product name. Standalone they
#: are meaningless here: this repository names one of these vendors' CI
#: system on most pages.
VENDOR_NAMES: tuple[tuple[str, int], ...] = (
    ("fbb933d154198eee", 6), ("bdf8695d7474398f", 9),
    ("370397e3eadd3581", 6), ("173dd1981bb2d7d7", 6),
    ("8b9a050a41949a6f", 3), ("2bc1d1293ae019c3", 4),
    ("9aa12d9af24f877f", 6),
)

#: Ordinary English words that contain a strong name as a substring.
#:
#: Matching is deliberately substring-based -- a name buried in a longer word
#: still counts -- and review demonstrated the cost: "philanthropic NGOs",
#: entirely plausible prose in a threat model, was reported as a forbidden
#: product name. Worse, the finding redacted the match, so the only
#: resolutions a reader could find were to delete the sentence or exempt the
#: file.
#:
#: A match is skipped only when the WHOLE enclosing word is one of these. A
#: name with anything else attached to it still fails.
#: Four entries were removed as dead: they contained neither strong name as
#: a substring, so no match could ever land inside them. A dead allowlist
#: entry is not harmless -- it widens the hole the day the strong-name set
#: grows, silently and in a file nobody is reading.
HOST_WORD_NAMES: tuple[tuple[str, int], ...] = (
    ("b1f91dbbdba30213", 13), ("b1cef8ff84248857", 12),
    ("a3dd6de8115f363c", 12), ("6782d1040112ebe2", 12),
    ("90dc4e5bb5d382a1", 17), ("c50ad8dcc1f1ddfe", 16),
    ("dacea0343e01a54f", 9),
)


def _by_length(pairs: tuple[tuple[str, int], ...]) -> dict[int, frozenset[str]]:
    """Group digests by the width of window that can match them."""
    grouped: dict[int, set[str]] = {}
    for digest, length in pairs:
        grouped.setdefault(length, set()).add(digest)
    return {length: frozenset(d) for length, d in grouped.items()}


#: Substituted for a matched name before the patterns run, so every pattern
#: below can be written against a product *position* without naming a
#: product. Single alphanumeric tokens, so `\b` behaves normally around them.
_PRODUCT_SENTINEL = "qqproductqq"
_COMMON_SENTINEL = "qqcommonproductqq"
_VENDOR_SENTINEL = "qqvendorqq"

#: What a sentinel appearing in the *input* is rewritten to. Review landed a
#: red CI run on a shared repository by committing the literal string
#: `written by qqproductqq`, naming no product at all -- the sentinels passed
#: through substitution untouched and reached the patterns. Neutralised on
#: the way in.
_SENTINEL_ESCAPE = "qq-sentinel-qq"

#: A named product, in the rewritten text.
PRODUCT = (rf"(?:{_VENDOR_SENTINEL}[-\s_]+)?"
           rf"(?:{_PRODUCT_SENTINEL}|{_COMMON_SENTINEL})")

#: A named product whose name is not also an ordinary English word. Used by
#: the loose "by/from <name>" pattern, which has no other context to lean on.
STRICT_PRODUCT = rf"(?:{_VENDOR_SENTINEL}[-\s_]+)?{_PRODUCT_SENTINEL}"

#: Generic words for an assistant. Deliberately NOT usable on their own in
#: prose: this project's rules are *about* an assistant, so "no data ever
#: reaches the assistant" and "never credit the assistant" are legitimate
#: text that must not be flagged. These count inside an explicit attribution
#: construction such as "written by the assistant".
#:
#: There is no `agent(?!\s*\d)` exemption any more. It was added so this
#: project's own role names ("reviewed by Agent 2") would survive, and review
#: pointed out what it actually bought: the authoring role is Agent 1, so the
#: lookahead whitelisted self-credit by precisely the role being guarded
#: against -- "Written by Agent 1" passed. The role phrasings survive without
#: it, because no pattern here pairs a *review* verb with a name; only the
#: authorship verbs reach a name, and "reviewed by" is not one of them.
#: The trailing `(?:\s*\d+)?` is the role index. Without it "Agent 1 wrote
#: this parser" matched nothing, because the digit sat between the noun and
#: the verb every pattern was anchored on -- the same digit the old lookahead
#: had been exempting.
#:
#: `a\.\s?i` deliberately has no trailing dot: the patterns end in `\b`, and
#: a `\b` after a full stop never matches, so spelling it "a.i." made the
#: whole construction unmatchable.
_ASSIST_NOUN = (r"(?:large\s+language\s+model|artificial\s+intelligence|"
                r"language\s+model|ai\s+assistant|chat\s?bot|a\.\s?i|"
                r"assistant|robot|agent|ai|llm|bot)(?:\s*\d+)?")

#: An optional determiner, tolerating one adjective between it and the noun,
#: so "a large language model" and "our internal bot" read the same as "an
#: AI". The previous version required the noun to sit immediately after the
#: determiner, which is why "a large language model" slipped through.
#: `\s*` after the determiner, not `\s+`. Invisible characters are stripped
#: before matching, so "written<ZWSP>by<ZWSP>an<ZWSP>AI" arrives as one glued
#: run with no spaces left in it at all -- and a `\s+` here was the single
#: thing keeping that from matching.
#: The separator between a determiner and the noun is `[-\s_]*`, not `\s*`.
#: Filenames are scanned too, and in a filename the spaces are hyphens:
#: "written-by-an-AI.txt" is the attribution, and a `\s` here was the only
#: reason it read as clean. Zero-width is why it is `*` and not `+` --
#: invisible characters are stripped before matching, so a glued run has no
#: separator left in it at all.
#: The adjective is length-bounded. Unbounded (`[a-z]+`) inside a repeated
#: group backtracks quadratically, and review measured what that costs on
#: this repository specifically: one tracked 40 KB sample containing
#: `GET /?x=AAAA...` took the guard from 4 s to 1 m 29 s, and an 8 MB blob of
#: that shape -- the cap this guard allows -- would hang a pre-push hook with
#: no output. `A`*N is the canonical overflow payload, and storing exactly
#: such samples is this project's purpose, so this was not a contrived input.
#: 24 is longer than any English adjective that matters here.
_DET = r"(?:(?:an?|the|our|my|its)[-\s_]*(?:[a-z]{1,24}[-\s_]+){0,2})?"

GENERIC = rf"{_DET}{_ASSIST_NOUN}"

#: Bare "model" was briefly admitted here, next to an authorship verb, to
#: catch "written by the model". Review showed that put the domain's most
#: common noun straight back in: "the detection model generated a false
#: positive", "the threat model generated during design review", "our model
#: implemented the heuristic" all became findings. The specific sentence the
#: plan named was fixed and its near neighbours were not.
#:
#: Dropped rather than narrowed. No tool's trailer says "written by the
#: model", so the catch was hypothetical while the false positives are
#: sentences this project will write -- and by this repository's own stated
#: reasoning, those are what get a guard switched off. "language model" and
#: "large language model" remain, and a named product is unaffected.
#: Either, for the verb constructions where the context already carries the
#: meaning.
ASSISTANT = rf"(?:{PRODUCT}|{GENERIC})"

GENERIC_VERB = GENERIC
ASSISTANT_VERB = ASSISTANT

#: Separators that may sit between an attribution verb and the name. Covers
#: "by: an AI", "by -- an AI", "by=an AI" as well as a plain space; every one
#: of those slipped past an earlier `\s+`-only version.
#:
#: The underscore is here because filenames are scanned, and snake_case is
#: the normal convention for a Python repository. `_DET` and the verb
#: separators were widened to `[-\s_]` for exactly that reason and this one
#: was missed, so `written-by-an-AI.txt` -- the suite's own showcase example
#: -- failed the guard while `written_by_an_AI.txt` committed, pushed and
#: printed "all checks passed". The likelier of the two spellings was the one
#: that passed.
SEP = r"[\s:=\-–—,_]*"

#: A word boundary that treats the underscore as a separator rather than a
#: word character. `\b` does not: after "by" in "co_authored_by_copilot" the
#: next character is `_`, which is a word character, so `\b` fails and the
#: pattern never matches. Widening SEP alone does not fix that -- the
#: boundary has to go too.
WB = r"(?![0-9A-Za-z])"

AUTHORSHIP_PATTERNS: tuple[tuple[str, str], ...] = (
    # Anchored to an assistant. An unanchored version blocked a legitimate
    # human pair-programming trailer, and a guard that rejects real
    # collaboration teaches people to strip real metadata for a green run.
    (rf"co[-\s_]?authored[-\s_]?(?:by|with){WB}"
     rf"(?=[^\n]{{0,200}}{ASSISTANT})",
     "Co-Authored-By an assistant"),
    # A bare name header is the most common attribution of all and has no verb
    # for the patterns below to hook on.
    (rf"\b(?:authors?|contributors?|credits?|attribution|maintainers?)\b"
     rf"\s*[:=][^\n]{{0,40}}?{ASSISTANT}\b", "attribution: Author: <assistant>"),
    (rf"__author__\s*=\s*['\"][^'\"\n]*{ASSISTANT}", "attribution: __author__"),
    (rf"@author\b{SEP}{ASSISTANT}\b", "attribution: @author tag"),
    (rf"\b{PRODUCT}\.(?:ai|com)/\w+", "assistant product URL"),
    (rf"{ASSISTANT}[-\s](?:generated|authored|written|assisted)\s+"
     rf"(?:commit|patch|file|code|module|boilerplate|implementation|change|"
     rf"function|test|script|docs?|documentation)\b",
     "attribution: <assistant>-generated <artifact>"),
    (rf"\b(?:credits?|attribution)\s*[:=]\s*{ASSISTANT}\b",
     "attribution: credit: <assistant>"),
    (rf"\b(?:via|h/t|hat\s+tip)\s+{ASSISTANT}\b", "attribution: via <assistant>"),
    (rf"\bassisted[-\s_]?by{SEP}{ASSISTANT}\b", "Assisted-By trailer"),
    (rf"\b(?:authored|written|created|drafted|generated|implemented|developed|"
     rf"transcribed|co[-\s_]?written|paraphrased|refactored)"
     rf"[-\s_]?by{SEP}{ASSISTANT_VERB}\b",
     "attribution: <verb> by <assistant>"),
    # "bot" and "robot" are out of this subset on purpose: in a security
    # repository a bot is malware, and "rules for detecting output from a bot
    # net" is a sentence this project will write. They stay in the generic
    # tier, where a verb has to carry them.
    #
    # The trailing lookahead rejects the adjectival reading. "derived from an
    # AI-generated phishing corpus" describes the corpus, not the author, and
    # review demonstrated it firing here.
    (rf"\b(?:by|from){SEP}"
     rf"(?:{STRICT_PRODUCT}|(?:an?|the|our)\s+"
     rf"(?:large\s+language\s+model|artificial\s+intelligence|"
     rf"language\s+model|ai\s+assistant|chat\s?bot|llm|ai))\b"
     rf"(?![-\s](?:generated|written|authored|assisted|driven|based|powered))"
     rf"(?!,?\s*(?:not|rather))"
     # Trailer position only. Mid-sentence, "the payload was produced by an
     # LLM in the red-team lab" is provenance prose about sample data, not a
     # credit -- and this pattern has no verb to tell the difference. Real
     # authorship phrasings reach the dedicated "<verb> by" pattern above,
     # so nothing is lost by requiring this one to end a clause.
     rf"(?=\s*(?:[,.;:)\]<>|]|\n|\Z))",
     "attribution: by/from <assistant>"),
    (rf"\bsigned[-\s_]?off[-\s_]?by{SEP}{ASSISTANT}\b", "Signed-off-by an assistant"),
    (rf"{ASSISTANT_VERB}\s+(?:drafted|ported|wrote|generated|authored|"
     rf"implemented|refactored)\b", "attribution: <assistant> <verb>"),
    # "assisted" needs its object. As a bare verb it fired on "AI assisted
    # reconnaissance is in scope", which is adjectival and is threat-model
    # prose; with "with" it is the credit it was meant to catch.
    (rf"{ASSISTANT}\s+assisted\s+(?:with|in)\b",
     "attribution: <assistant> assisted with"),
    # "created|made|built|helped|fixed|added" stay product-only: a process
    # document legitimately says an assistant helped with the work, and
    # flagging that teaches people to delete their own rules.
    (rf"{PRODUCT}\s+(?:created|made|built|helped|fixed|added)\b",
     "attribution: <assistant> <verb>"),
    # "helped write/build/..." is attribution; a bare "the assistant helped"
    # in a process document is not, so the second verb is what distinguishes
    # them rather than the subject.
    (rf"{ASSISTANT}\s+helped\s+(?:to\s+)?"
     rf"(?:write|build|implement|create|draft|author|design|develop)\b",
     "attribution: <assistant> helped <verb>"),
    (rf"{ASSISTANT}['’]s\s+(?:suggestion|idea|work|code)\b",
     "attribution: <assistant>'s suggestion"),
    (rf"\b(?:co[-\s_]?developed|written|built|made|authored)\s+with{SEP}{ASSISTANT}\b",
     "attribution: built with <assistant>"),
    (rf"\bwith\s+(?:the\s+)?(?:help|assistance)\s+of{SEP}{ASSISTANT}\b",
     "attribution: with help of <assistant>"),
    (rf"\b(?:courtesy\s+of|thanks\s+to){SEP}{ASSISTANT}\b",
     "attribution: courtesy of <assistant>"),
    # Anchored to its object. A 60-character lookahead window was defeated
    # by any generic word nearby: "this rulepack was generated with
    # soc-sigma compile from the detection model" fired on "model", and the
    # comment above it claimed to have been written to avoid exactly that
    # sentence. Unanchored entirely it fires on ordinary build prose, so the
    # object is what it has to be tied to.
    (rf"\bgenerated[-\s_]+with{SEP}{ASSISTANT}{WB}",
     '"Generated with <assistant>" footer'),
    # Anchored to an artifact noun so it does not fire on a detection rule
    # described as "detects AI-generated phishing content".
    (rf"\b(?:ai|llm|ml)[-\s]?(?:generated|authored|written|assisted)\s+"
     rf"(?:commit|patch|file|code|module|boilerplate|implementation|change|"
     rf"function|test|script|docs?|documentation)\b",
     "attribution: AI-generated <artifact>"),
    # Forms an independent review demonstrated passing. Each one is a more
    # natural way to write the credit than several of the forms already
    # covered, which is the uncomfortable part: the pattern set had been
    # grown from the phrasings I happened to think of.
    (rf"\boutput\s+of{SEP}{ASSISTANT}\b", "attribution: output of <assistant>"),
    (rf"\bpair[-\s_]?program(?:med|ming)\s+with{SEP}{ASSISTANT}\b",
     "attribution: pair-programmed with <assistant>"),
    # Narrowed to the authoring claim. The broad version fired on "AI
    # assisted reconnaissance is in scope" and "AI assistance from attackers
    # is modelled" -- both threat-model prose, both in this project's subject
    # matter. The adjectival "AI-assisted <code artifact>" form is covered by
    # the artifact-anchored pattern further down.
    (rf"\b(?:ai|llm)\s+assistance\s+(?:was\s+|has\s+been\s+)?used\b",
     "attribution: AI assistance was used"),
    (rf"\b(?:machine|automated|robot)\s+assistance\b",
     "attribution: machine assistance"),
    (rf"\bvibe[-\s_]?cod(?:ed|ing)\b", "attribution: vibe-coded"),
    # A no-reply address on an assistant vendor's domain is the default shape
    # of a generated trailer. Built from the product list, so this source
    # names no vendor.
    (rf"\b[\w.+-]*@[\w.-]*{PRODUCT}[\w.-]*\.(?:com|ai|dev)\b",
     "assistant vendor email"),
)

_COMPILED = tuple((re.compile(p, re.IGNORECASE), label) for p, label in AUTHORSHIP_PATTERNS)

#: Paths exempt from the authorship scan.
#:
#: These files necessarily *quote* the forbidden phrases in order to forbid
#: them. Exempted by EXACT path and nothing else -- a wildcard, or a directory
#: prefix, would let anyone land a file in an exempt location and sail through.
#:
#: The trade-off is real and is recorded in docs/decisions_log.md: content
#: hidden inside an exempt file is unscanned. The list is kept short for that
#: reason, and every entry is a file whose subject *is* the rule.
SCAN_EXEMPT_PATHS = frozenset({
    "PROJECT_LOOP.md",
    "AGENTS.md",
    "scripts/preflight.py",
    "tests/test_preflight.py",
})

# Two files have been removed from this list: docs/plans/T1_plan.md and
# lessons_learned.md. Both are appended to on every task, so both were
# growing unscanned surface, and the first of them turned out to be hiding a
# real mention.
#
# docs/plans/T1_plan.md was on this list and has been removed. It was exempt
# because it quoted a product name as an example of what the guard catches --
# and being exempt, the guard never saw it, so the mention sat in a tracked
# file through three review rounds. The example was reworded to describe the
# shape instead, which cost nothing and shrank the unscanned surface by a
# file. Every remaining entry is a file whose subject *is* the rule.

CAPTURE = "packet capture -- ships whatever was on the wire"

#: Files that should never be tracked, now or in any past commit. The .db entry
#: is not hypothetical: a soc_events.db from a test run leaked into a generated
#: patch once already. Matched case-insensitively -- Windows will happily
#: commit EVENTS.DB.
FORBIDDEN_TRACKED = (
    (r"\.db$", "SQLite store -- generated, and ships whatever traffic was in it"),
    (r"\.db-wal$", "SQLite WAL"),
    (r"\.db-shm$", "SQLite shared memory"),
    (r"\.sqlite3?$", "SQLite store"),
    (r"(^|/)__pycache__/", "bytecode"),
    (r"\.pyc$", "bytecode"),
    (r"(^|/)\.pytest_cache/", "test cache"),
    (r"(^|/)socd/target/", "Rust build output"),
    (r"(^|/)\.env(\.|$)", "environment file -- the classic credential leak"),
    (r"\.pem$", "private key material"),
    (r"\.key$", "private key material"),
    (r"\.p12$", "key store"),
    (r"\.pfx$", "key store"),
    (r"(^|/)id_(rsa|dsa|ecdsa|ed25519)$", "private key material"),
    (r"\.(ppk|jks|keystore|kdbx)$", "key store"),
    (r"\.(asc|gpg)$", "key material"),
    (r"(^|/)\.(netrc|npmrc|pypirc)$", "credential file"),
    (r"(^|/)credentials\.json$", "credential file"),
    (r"(^|/)secrets?\.ya?ml$", "secret file"),
    # A capture ships real traffic for exactly the reason a .db does. A
    # made-up one is let through: see why_not_made_up.
    (r"\.pcap(ng)?$", CAPTURE),
)

LOG_ALLOWED_PREFIX = "samples/"

#: Blobs above this are reported as unscanned rather than silently skipped.
#: An unscanned object must never be folded into a pass.
MAX_BLOB_BYTES = 8 * 1024 * 1024

#: The character classes are derived from the RUNNING interpreter's Unicode
#: database, at import, every time.
#:
#: They used to be frozen tuples of ranges: generated from `unicodedata` once
#: and pasted into this file, which itself fixed a hand-written list that had
#: missed 129 format code points including the tag block used to smuggle
#: invisible text. That fix was only half of one, and the missing half cost a
#: real bypass -- the tables were a snapshot of Unicode 13.0 (Python 3.10),
#: and on a newer interpreter they silently stopped covering what Unicode had
#: added since. Measured on a Windows Python: **9 format and 62 combining
#: code points were not stripped**, every one of them usable to break a word
#: up so the patterns no longer match it.
#:
#: Nothing warned. The tables looked machine-generated, the comment said they
#: were generated, and the suite passed -- on the interpreter that had
#: generated them. Only a test comparing them against the running
#: `unicodedata`, run on a machine with a newer Python, caught it.
#:
#: The scan costs about a tenth of a second at import, which is nothing for a
#: pre-push guard and buys a class that cannot go stale. "Generated from
#: data" has to mean generated *now*, not generated once.
#:
#: Note the two scans use different tests, matching what each class is for:
#: category Cf for format characters, and a non-zero *combining class* for
#: marks -- which is not the same set as categories Mn/Mc/Me.


def _unicode_ranges() -> tuple[tuple[tuple[int, int], ...], tuple[tuple[int, int], ...]]:
    """Scan the whole code space once: (format ranges, combining ranges)."""
    category = unicodedata.category
    combining_class = unicodedata.combining
    cf: list[int] = []
    combining: list[int] = []
    for code_point in range(0x110000):
        char = chr(code_point)
        if category(char) == "Cf":
            cf.append(code_point)
        if combining_class(char):
            combining.append(code_point)

    def to_ranges(points: list[int]) -> tuple[tuple[int, int], ...]:
        out: list[tuple[int, int]] = []
        first = last = None
        for point in points:
            if first is None:
                first = last = point
            elif point == last + 1:
                last = point
            else:
                out.append((first, last))
                first = last = point
        if first is not None:
            out.append((first, last))
        return tuple(out)

    return to_ranges(cf), to_ranges(combining)


_CF_RANGES, _COMBINING_RANGES = _unicode_ranges()

#: Invisible code points that are neither Cf nor combining: soft hyphen,
#: Mongolian vowel separator, combining grapheme joiner, and the variation
#: selectors (combining class 0, so both scans miss them -- U+FE0F is the
#: common one).
_EXTRA_INVISIBLE = (0x00AD, 0x180E, 0x034F)
_EXTRA_INVISIBLE_RANGES = ((0xFE00, 0xFE0F), (0xE0100, 0xE01EF))


def _char_class(ranges, extra=()):
    """Build a regex character class from (lo, hi) ranges plus loose points."""
    parts = []
    for lo, hi in ranges:
        parts.append(chr(lo) if lo == hi else f"{chr(lo)}-{chr(hi)}")
    parts.extend(chr(cp) for cp in extra)
    return re.compile("[" + "".join(parts) + "]")


_INVISIBLE_RE = _char_class(_CF_RANGES + _EXTRA_INVISIBLE_RANGES, _EXTRA_INVISIBLE)
_COMBINING_RE = _char_class(_COMBINING_RANGES)

#: Unicode dashes folded to ASCII. NFKD leaves U+2010-U+2015 alone, so
#: "Co\u2011Authored\u2011By" matched nothing.
_DASHES = {chr(c): "-" for c in range(0x2010, 0x2016)}
_DASHES.update({"\u2212": "-", "\ufe58": "-", "\ufe63": "-", "\uff0d": "-"})

#: Cyrillic and Greek lookalikes mapped to their Latin twins, plus the dashes.
#:
#: This table is a convenience, NOT the defence. It is hand-written, so it is
#: a denylist and is always one character behind -- it mapped Cyrillic es but
#: not dze, so one spelling of a word folded and another did not. Review
#: found exactly that. Completeness comes from `find_unreadable_words`
#: below, which needs no table. The table still buys a clean folded form, so
#: a flagged line reads as the phrase it was trying to be.
HOMOGLYPHS = str.maketrans({
    "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041a": "K", "\u041c": "M",
    "\u041d": "H", "\u041e": "O", "\u0420": "P", "\u0421": "C", "\u0422": "T",
    "\u0425": "X", "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p",
    "\u0441": "c", "\u0443": "y", "\u0445": "x", "\u0456": "i", "\u0458": "j",
    "\u04bb": "h", "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0396": "Z",
    "\u0397": "H", "\u0399": "I", "\u039a": "K", "\u039c": "M", "\u039d": "N",
    "\u039f": "O", "\u03a1": "P", "\u03a4": "T", "\u03a7": "X", "\u03bf": "o",
    "\u0501": "d", "\u051b": "q", "\u0261": "g", "\u1d0f": "O",
    **_DASHES,
})


def canonical(text: str) -> str:
    """Fold a string to the form the patterns are matched against.

    NFKD first so decomposed and precomposed forms agree, then invisible
    characters removed, then homoglyphs and dashes mapped, then remaining
    combining marks dropped. That order matters: a homoglyph can carry a
    combining mark, and normalising afterwards would put it back.

    The two character classes are generated from `unicodedata` rather than
    listed by hand, and the substitutions run in C -- a per-character
    generator over a multi-megabyte blob builds one pointer per character.
    """
    folded = unicodedata.normalize("NFKD", text)
    folded = _INVISIBLE_RE.sub("", folded)
    folded = folded.translate(HOMOGLYPHS)
    return _COMBINING_RE.sub("", folded)


_ALNUM_RUN = re.compile(r"[0-9A-Za-z]+")

#: Letters that carry a diacritic rather than a writing system of their own.
#: Excluded from the script comparison, or any decomposed accented word would
#: read as a mixture of "LATIN" and "COMBINING".
_MARK_CATEGORIES = frozenset({"Mn", "Mc", "Me"})

_SCRIPT_CACHE: dict[str, str] = {}


def _script_of(ch: str) -> str:
    """The writing system a character belongs to, from its Unicode name.

    The first word of a character's name is its script ("CYRILLIC SMALL
    LETTER A"), so this needs no table and no network. Cached because the
    lookup is the expensive part and real text repeats characters.
    """
    cached = _SCRIPT_CACHE.get(ch)
    if cached is not None:
        return cached
    try:
        script = unicodedata.name(ch).split()[0]
    except ValueError:
        script = "UNKNOWN"
    _SCRIPT_CACHE[ch] = script
    return script


_WORD_RUN = re.compile(r"[^\W\d_]+", re.UNICODE)


def find_unreadable_words(folded: str) -> list[tuple[str, str]]:
    """Flag any word that does not fold to ASCII.

    This replaces trying to enumerate lookalike characters, which is a
    denylist and so always one character behind: the old table mapped one
    Cyrillic letter but not its neighbour, so one spelling of a word folded
    and another sailed through.

    Detecting *mixed writing systems* was the first replacement, and is still
    reported because it gives the better message -- but it is not complete
    either, which is worth stating since it sounds like it should be. The
    Latin block contains its own lookalikes: small-capital and phonetic
    letters are LATIN by script, so a word built from them mixes nothing,
    passes a script test, and still reads on screen as ordinary text. Two
    such spellings beat the script test while this was being written.

    What is complete is the duller claim: after folding, this guard can read
    only ASCII. A word containing anything else is one it cannot scan, and
    per this module's own rule, "I could not check" must never read as
    "there is nothing wrong". So it is reported rather than skipped.

    The cost of that strictness was measured rather than assumed: this
    repository contains zero non-ASCII letters surviving the fold, so the
    rule costs nothing today. If legitimate non-ASCII text is added later --
    a sample payload in another script, say -- the finding names the code
    points, and the two honest options are to normalise the text or to exempt
    that file by exact path. Neither is silent.
    """
    hits: list[tuple[str, str]] = []
    for match in _WORD_RUN.finditer(folded):
        word = match.group(0)
        if word.isascii():
            continue
        exotic = [ch for ch in word if not ch.isascii()]
        if not exotic:
            continue
        scripts = {
            _script_of(ch) for ch in word
            if unicodedata.category(ch) not in _MARK_CATEGORIES
        }
        scripts.discard("UNKNOWN")
        reason = ("mixes writing systems" if len(scripts) > 1
                  else "non-ASCII letters")
        codes = " ".join(f"U+{ord(ch):04X}" for ch in dict.fromkeys(exotic))
        line = folded.count("\n", 0, match.start()) + 1
        column = match.start() - (folded.rfind("\n", 0, match.start()) + 1) + 1
        # The word itself is not echoed. It is a lookalike spelling of
        # whatever it is imitating, so printing it puts that spelling in the
        # console and in CI logs -- which is what find_strong_names
        # deliberately redacts, and the two should not disagree.
        hits.append((f"unreadable word, {reason} -- not scannable as written",
                     f"<redacted, line {line} column {column}, {codes}>"))
    return hits


def _collapse(folded: str) -> tuple[str, list[int]]:
    """The text reduced to lowercase letters and digits, with an index map.

    One stream in which separators, case, camelCase and deliberate glueing
    all disappear, so a single substring pass covers every way a name can be
    broken up or buried inside a longer word.

    The index map is what makes a finding actionable: it maps each position
    back to an offset in the folded text, so a hit can be reported as a line
    and column instead of an offset into a stream the reader cannot see.
    """
    chars: list[str] = []
    index: list[int] = []
    for position, char in enumerate(folded):
        if char.isascii() and (char.isalpha() or char.isdigit()):
            chars.append(char.lower())
            index.append(position)
    return "".join(chars), index


_HOST_WORD_BY_LENGTH = _by_length(HOST_WORD_NAMES)

_STRONG_INDEX_CACHE: dict[tuple[tuple[str, int], ...],
                          dict[int, frozenset[str]]] = {}


def _enclosing_word(folded: str, start: int, stop: int) -> str:
    """The whole alphabetic word containing folded[start:stop]."""
    left, right = start, stop
    while left > 0 and folded[left - 1].isalpha():
        left -= 1
    while right < len(folded) and folded[right].isalpha():
        right += 1
    return folded[left:right].lower()


def _is_allowed_host_word(word: str) -> bool:
    digests = _HOST_WORD_BY_LENGTH.get(len(word))
    return bool(digests) and name_digest(word) in digests


def find_strong_names(folded: str) -> list[tuple[str, str]]:
    """Occurrences of a name that is forbidden in any context.

    Hashes every window of each stored name width over the collapsed stream,
    so a name split by separators, written in a different case, camelCased or
    glued inside a longer word is all one pass.

    The match itself is never echoed -- printing it would put the name in the
    console and in CI logs, which is the thing being avoided. A line and
    column are reported instead, which is what a reader actually needs and
    what the previous version failed to give.
    """
    collapsed, index = _collapse(folded)
    # Memoised on the tuple itself rather than hoisted to module level, so a
    # test that swaps STRONG_NAMES still exercises the real lookup.
    by_length = _STRONG_INDEX_CACHE.get(STRONG_NAMES)
    if by_length is None:
        by_length = _STRONG_INDEX_CACHE[STRONG_NAMES] = _by_length(STRONG_NAMES)
    hits: list[tuple[str, str]] = []
    seen: set[int] = set()
    for length, digests in by_length.items():
        for i in range(len(collapsed) - length + 1):
            if name_digest(collapsed[i:i + length]) not in digests:
                continue
            origin = index[i]
            # A strong name is a substring of several ordinary English words.
            # Skip only when the entire enclosing word is allowlisted.
            word = _enclosing_word(folded, origin, index[i + length - 1] + 1)
            if _is_allowed_host_word(word):
                continue
            if origin in seen:
                continue
            seen.add(origin)
            line = folded.count("\n", 0, origin) + 1
            column = origin - (folded.rfind("\n", 0, origin) + 1) + 1
            hits.append(("forbidden product name",
                         f"<redacted, line {line} column {column}>"))
    return hits


_WEAK_BY_LENGTH = _by_length(UNAMBIGUOUS_NAMES)
_COMMON_BY_LENGTH = _by_length(AMBIGUOUS_NAMES)
_VENDOR_BY_LENGTH = _by_length(VENDOR_NAMES)

#: Longest run that gets a per-position window scan. Longer than any word.
_MAX_SCANNED_RUN = 64

#: Longest-first, so a name that is a prefix of another does not win.
_WEAK_WIDTHS = tuple(sorted(
    set(_WEAK_BY_LENGTH) | set(_COMMON_BY_LENGTH) | set(_VENDOR_BY_LENGTH),
    reverse=True))


#: A name-bearing run: alphanumerics, plus internal hyphens and underscores
#: so a product name written with a separator inside it is still one unit.
#: "Chat-GPT" is the product's own name with a hyphen in it, and scanning
#: alphanumeric runs alone split it into two pieces that matched nothing.
_NAME_RUN = re.compile(r"[0-9A-Za-z]+(?:[-_][0-9A-Za-z]+)*")


def _substitute_names(folded: str) -> str:
    """Replace product and vendor names with their sentinels.

    This is what lets every pattern be written against a product *position*
    without any pattern naming a product.

    A window is run across each run's separator-free form rather than hashing
    the run as a whole. Review demonstrated why: whole-run equality meant
    every glued form escaped -- a vendor and product concatenated, a product
    with a suffix, a product with a word stuck to either end. Those are real
    trailers from real tools, not contrivances.

    Known limit, kept deliberately: junk immediately before the name, as in
    "written by xCopilot", leaves the stray letter sitting between the verb
    and the sentinel, and no pattern matches. Closing it would mean letting
    the attribution verbs skip arbitrary characters, which buys a contrived
    case at the price of real false positives.
    """
    folded = (folded.replace(_PRODUCT_SENTINEL, _SENTINEL_ESCAPE)
                    .replace(_COMMON_SENTINEL, _SENTINEL_ESCAPE)
                    .replace(_VENDOR_SENTINEL, _SENTINEL_ESCAPE))

    def repl(match: "re.Match[str]") -> str:
        run = match.group(0)
        squeezed = "".join(ch for ch in run if ch not in "-_").lower()
        # Window-scan prose-length runs only. The scan costs one digest per
        # (position, width), which is fine across words and not fine across a
        # 40,000-character run of one letter -- and such a run is an overflow
        # payload, which this repository stores on purpose, not a sentence
        # with a product name in it. Longer runs get whole-run matching; the
        # strong tier still scans every window of every length regardless.
        if len(squeezed) > _MAX_SCANNED_RUN:
            for candidate in (squeezed, squeezed.rstrip("0123456789")):
                digest = name_digest(candidate) if candidate else ""
                if digest in _WEAK_BY_LENGTH.get(len(candidate), ()):
                    return f" {_PRODUCT_SENTINEL} "
                if digest in _COMMON_BY_LENGTH.get(len(candidate), ()):
                    return f" {_COMMON_SENTINEL} "
                if digest in _VENDOR_BY_LENGTH.get(len(candidate), ()):
                    return f" {_VENDOR_SENTINEL} "
            return run
        # Map each squeezed position back to its position in the run, so the
        # characters a match did not cover are emitted unchanged.
        origin = [i for i, ch in enumerate(run) if ch not in "-_"]

        # Spans are collected against the squeezed form and then applied to
        # the ORIGINAL run, so every character a match did not cover survives
        # verbatim -- separators included. Emitting character-by-character
        # from the squeezed form silently deleted the hyphens out of every
        # run, which mangled "Generated-with-an-AI.md" into one word and left
        # the patterns nothing to match.
        spans: list[tuple[int, int, str]] = []
        # Whether everything consumed from this run so far has been vendor
        # names. The ambiguous tier needs it: that tier may only match a
        # whole run, which keeps "written by bards" quiet -- but it meant a
        # vendor glued to an ambiguous product never matched at all, so
        # "Co-Authored-By: OpenAI-Codex" passed while "written by Codex"
        # failed. The one combination the vendor tier exists for was the one
        # it could not reach.
        only_vendor = True
        i = 0
        while i < len(squeezed):
            for width in _WEAK_WIDTHS:
                if i + width > len(squeezed):
                    continue
                digest = name_digest(squeezed[i:i + width])
                if digest in _WEAK_BY_LENGTH.get(width, ()):
                    sentinel = _PRODUCT_SENTINEL
                elif (digest in _COMMON_BY_LENGTH.get(width, ())
                      and only_vendor and i + width == len(squeezed)):
                    # Substring matching, for this tier only, has to be the
                    # whole run. These names ARE ordinary English words, so a
                    # substring match reported "written by bards" as an
                    # attribution -- the exact shape of false positive the
                    # tier exists to avoid.
                    sentinel = _COMMON_SENTINEL
                elif digest in _VENDOR_BY_LENGTH.get(width, ()):
                    sentinel = _VENDOR_SENTINEL
                else:
                    continue
                spans.append((origin[i], origin[i + width - 1] + 1, sentinel))
                only_vendor = only_vendor and sentinel == _VENDOR_SENTINEL
                i += width
                break
            else:
                only_vendor = False
                i += 1

        if not spans:
            return run

        out: list[str] = []
        cursor = 0
        for begin, finish, sentinel in spans:
            out.append(run[cursor:begin])
            out.append(f" {sentinel} ")
            cursor = finish
        out.append(run[cursor:])
        return "".join(out)

    cache: dict[str, str] = {}

    def cached(match: "re.Match[str]") -> str:
        run = match.group(0)
        if len(run) > _MAX_SCANNED_RUN:
            return repl(match)
        try:
            return cache[run]
        except KeyError:
            cache[run] = result = repl(match)
            return result

    return _NAME_RUN.sub(cached, folded)


_ASCII_TEXT = frozenset(chr(c) for c in range(0x20, 0x7F)) | set("\t\n\r\f\v")


def _text_like(text: str) -> bool:
    """True when a decoded string is plausibly prose rather than byte soup.

    The unreadable-word rule reports any word that does not fold to ASCII,
    which is the completeness backstop for lookalike characters -- and it is
    unusable on binaries. Measured, decoded as UTF-8: `/bin/sh` yields 333
    non-ASCII words and `git` 9,508. Even the narrower "word mixing ASCII and
    non-ASCII" variant yields 46 and 1,312. Reporting those would be a false
    positive on every shared object in every repository.

    So the test is on the DECODED STRING, not on the raw bytes. An earlier
    revision tested the bytes, which made every UTF-16 file "binary" --
    UTF-16 is roughly half NUL -- and so switched the rule off for the one
    encoding this module's own docstring says the guard exists to handle.
    Review landed a lookalike trailer in a UTF-16 file with a green run.

    Decoded correctly, a UTF-16 English document is ~100% ASCII and is
    checked; a binary decoded as UTF-16 is mostly not, and is not.

    The residual limit, stated rather than papered over: a lookalike
    character inside a genuinely binary tracked file is not detected. The
    mitigation is that `check_tracked_artefacts` already restricts which
    binaries may be tracked at all, so such a file is a reviewable anomaly
    rather than routine.
    """
    if not text:
        return True
    sample = text[:8192]
    ascii_ish = sum(1 for ch in sample if ch in _ASCII_TEXT)
    return ascii_ish / len(sample) >= 0.90


def find_attribution(text: str,
                     scan_unreadable: bool | None = None) -> list[tuple[str, str]]:
    """Return (label, matched text) for every attribution found.

    `scan_unreadable` defaults to deciding per input via `_text_like`.
    """
    folded = canonical(text)
    if scan_unreadable is None:
        scan_unreadable = _text_like(folded)
    hits: list[tuple[str, str]] = (
        list(find_unreadable_words(folded)) if scan_unreadable else [])
    hits.extend(find_strong_names(folded))
    rewritten = _substitute_names(folded)
    for pattern, label in _COMPILED:
        for match in pattern.finditer(rewritten):
            hits.append((label, match.group(0)))
    return hits


#: Bare assistant words, for the identity context only. A commit author field
#: is not prose -- there is no legitimate sentence in it that could be about
#: an assistant rather than crediting one -- so the generic tier is matched
#: bare there. Review found the previous backstop inert for exactly this
#: reason: it called the prose matcher on a bare name, and the generic tier is
#: by design unmatched without a verb construction, so a bare assistant name
#: in an author field passed as both author and committer.
_BARE_ASSISTANT_RE = re.compile(
    r"\b(?:large\s+language\s+model|artificial\s+intelligence|"
    r"language\s+model|ai\s+assistant|chat\s?bot|a\.\s?i|"
    r"assistant|robot|agent|ai|llm|bot)\b",
    re.IGNORECASE,
)


def find_identity_attribution(name: str) -> list[tuple[str, str]]:
    """Attribution in a commit author or committer name."""
    folded = canonical(name)
    hits: list[tuple[str, str]] = list(find_unreadable_words(folded))
    hits.extend(find_strong_names(folded))
    rewritten_name = _substitute_names(folded)
    if (_PRODUCT_SENTINEL in rewritten_name
            or _COMMON_SENTINEL in rewritten_name):
        hits.append(("identity names a product", "<redacted>"))
    match = _BARE_ASSISTANT_RE.search(folded)
    if match:
        hits.append(("identity names an assistant", match.group(0)))
    return hits


def find_attribution_bytes(data: bytes) -> list[tuple[str, str]]:
    """Scan raw bytes under every encoding this repo plausibly contains.

    UTF-8 alone is not enough. PowerShell 5.1 -- the shell on the machine this
    guard was written for -- emits UTF-16LE from `>` and `Out-File` by
    default, and a UTF-16 file decoded as UTF-8 reads as `C.o.-.A...`, which
    matches nothing. A guard blind to its own platform's default encoding is
    worse than no guard, because it reports a confident pass.
    """
    hits = find_attribution(data.decode("utf-8", errors="replace"))

    # Scan the WHOLE buffer for a NUL, not the first 4 KiB. A 4 KiB window is
    # defeated by prepending 5 KiB of spaces -- exactly the shape of bypass
    # this guard exists to stop. `in` on bytes is a C-level memchr; the cost
    # is irrelevant beside the decodes it gates.
    if b"\x00" not in data and data[:4] not in (
        b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff", b"\xff\xfe", b"\xfe\xff"
    ):
        return hits

    encodings = ["utf-16-le", "utf-16-be"]
    if len(data) % 4 == 0:
        encodings += ["utf-32-le", "utf-32-be"]

    wide_hits: list[tuple[str, str]] = []
    for encoding in encodings:
        try:
            decoded = data.decode(encoding, errors="replace")
        except (LookupError, ValueError):
            continue
        for label, matched in find_attribution(decoded):
            wide_hits.append((f"{label} [{encoding}]", matched))

    if wide_hits:
        # Deduplicate: the same trailer matched under both an explicit
        # encoding and the fallback below would otherwise be reported twice,
        # doubling the finding count a human reads as severity.
        seen = set()
        for label, matched in wide_hits:
            key = (label.split(" [")[0], matched)
            if key not in seen:
                seen.add(key)
                hits.append((label, matched))
        return hits

    # Fallback for any fixed-width wide encoding not listed above: drop the
    # NULs and run the matcher once more. Only reached when the explicit
    # decodes found nothing -- it costs ~3.5x a single pass, and running it
    # unconditionally made a guard over full history slow enough to skip.
    stripped = data.replace(b"\x00", b"")
    if stripped != data:
        for label, matched in find_attribution(
                stripped.decode("utf-8", errors="replace"),
                scan_unreadable=False):
            hits.append((f"{label} [nul-stripped]", matched))
    return hits


# ---------------------------------------------------------------------------
# Result plumbing
# ---------------------------------------------------------------------------

class GuardError(RuntimeError):
    """The guard could not complete a check. Never the same as 'passed'."""


@dataclass
class Check:
    name: str
    passed: bool
    skipped: bool = False
    detail: str = ""
    findings: list[str] = field(default_factory=list)
    #: True when the skip means "not applicable here" (no rules/, no tests/)
    #: rather than "the tool is missing and I could not look". Only the former
    #: is allowed to coexist with a successful exit.
    not_applicable: bool = False

    @property
    def status(self) -> str:
        return "SKIP" if self.skipped else ("PASS" if self.passed else "FAIL")


#: Environment variables that silently repoint git at a different repository.
#: git sets GIT_DIR in the hook environment, and this script is meant to run
#: from a pre-push hook -- so this is the normal case, not an exotic attack.
_GIT_ENV_OVERRIDES = (
    "GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR",
    "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_CEILING_DIRECTORIES", "GIT_NAMESPACE",
)


def _clean_env() -> dict[str, str]:
    return {k: v for k, v in os.environ.items() if k not in _GIT_ENV_OVERRIDES}


def git(*args: str, cwd: Path, stdin: str | None = None) -> str:
    """Run git and return stdout, raising on any failure.

    An earlier version swallowed non-zero exits and returned "". That turned
    every git failure into a green run: a fake `git` exiting 128 (the shape of
    'detected dubious ownership', the most common failure on Windows) produced
    "0 tracked files scanned ... all checks passed". Silence is not evidence.
    """
    result = subprocess.run(
        # --no-replace-objects: a refs/replace entry otherwise hides the
        # replaced commit's blobs from the history scan.
        ["git", "--no-replace-objects", *args], cwd=str(cwd),
        capture_output=True, input=stdin, text=True,
        encoding="utf-8", errors="replace", env=_clean_env(),
    )
    if result.returncode != 0:
        first = result.stderr.strip().splitlines()
        raise GuardError(
            f"git {' '.join(args[:3])} failed (exit {result.returncode}): "
            f"{first[0] if first else '(no stderr)'}"
        )
    return result.stdout


def assert_repo_is(repo: Path) -> None:
    """Confirm git resolves to the repository we were asked about."""
    top = git("rev-parse", "--show-toplevel", cwd=repo).strip()
    if not top:
        raise GuardError("git did not report a work tree")
    if Path(top).resolve() != repo.resolve():
        raise GuardError(
            f"git resolves to {top!r}, not {str(repo)!r} -- a GIT_DIR or "
            f"GIT_WORK_TREE in the environment is redirecting the audit"
        )


# ---------------------------------------------------------------------------
# Authorship
# ---------------------------------------------------------------------------

def _tracked_entries(repo: Path) -> list[tuple[str, str]]:
    """(mode, path) for every tracked entry, so gitlinks and symlinks are
    distinguishable from ordinary files."""
    raw = git("ls-files", "-s", "-z", cwd=repo)
    entries: list[tuple[str, str]] = []
    for record in raw.split("\0"):
        if not record.strip():
            continue
        meta, _, path = record.partition("\t")
        fields = meta.split()
        if fields and path:
            entries.append((fields[0], path))
    return entries


def check_tree_authorship(repo: Path) -> Check:
    findings: list[str] = []
    entries = _tracked_entries(repo)
    if not entries:
        raise GuardError("no tracked files -- refusing to report a pass")

    unreadable: list[str] = []
    submodules: list[str] = []
    oversized: list[str] = []
    for mode, rel in entries:
        # The path itself. The rule names filenames explicitly and no call
        # site ever passed one to the matcher, so a file called after a
        # product -- or "written-by-an-AI.txt" -- was never looked at.
        # Checked for every entry, including gitlinks and symlinks whose
        # content this scan skips: the name is the finding there.
        for label, matched in find_attribution(rel):
            findings.append(f"{rel}: path {label} -- {matched!r}")
        if mode == "160000":
            # A gitlink points at another repository's history, which this
            # guard does not cross into. Reported, never folded into a pass.
            submodules.append(rel)
            continue
        if mode == "120000":
            # A symlink's bytes are the target path, already covered by the
            # history scan. Reading through it would pull in content from
            # outside the repo and make results depend on machine state.
            continue
        if rel in SCAN_EXEMPT_PATHS:
            continue
        try:
            # Size first. Reading a 64 MB tracked file peaked at 800 MB RSS;
            # the cap belongs on both paths, not only on history.
            if (repo / rel).stat().st_size > MAX_BLOB_BYTES:
                oversized.append(rel)
                continue
            data = (repo / rel).read_bytes()
        except FileNotFoundError:
            # A tracked file deleted in the worktree without `git rm`. The
            # staged blob is still what a push would carry, so scan that and
            # move on. Reporting "tracked but unreadable" for an ordinary
            # dirty worktree is the kind of noise that gets a guard switched
            # off, and the content is right there in the index.
            try:
                data = git("cat-file", "blob", f":{rel}", cwd=repo).encode(
                    "utf-8", errors="surrogateescape")
            except GuardError:
                unreadable.append(rel)
                continue
            for label, matched in find_attribution_bytes(data):
                findings.append(f"{rel}: staged (deleted in worktree) "
                                f"{label} -- {matched!r}")
            continue
        except (OSError, ValueError):
            unreadable.append(rel)
            continue
        for label, matched in find_attribution_bytes(data):
            findings.append(f"{rel}: {label} -- {matched!r}")

        # And the staged bytes, which are what a commit would actually
        # contain. Review pointed out that a check named for the working tree
        # read only the on-disk bytes, so staging a violation and then
        # cleaning the file passed it. The history check catches that once it
        # is committed, but a pre-push guard reporting a pass on content it
        # is about to push is the wrong order to find out.
        try:
            staged = git("cat-file", "blob", f":{rel}", cwd=repo).encode(
                "utf-8", errors="surrogateescape")
        except GuardError:
            staged = b""
        if staged and staged != data:
            for label, matched in find_attribution_bytes(staged):
                findings.append(f"{rel}: staged {label} -- {matched!r}")

    for rel in submodules:
        findings.append(f"{rel}: submodule -- this guard does not scan "
                        f"submodule history; run it inside that repo too")
    for rel in unreadable:
        findings.append(f"{rel}: tracked but unreadable -- cannot be cleared")
    for rel in oversized:
        findings.append(f"{rel}: larger than the {MAX_BLOB_BYTES} scan limit "
                        f"-- not scanned, so not cleared")

    # The digest counts are in the detail line on purpose. The previous
    # version's name list could be absent without the output changing, so a
    # reduced run and a full run were indistinguishable. These numbers are
    # the same in every clone, and a reviewer can see that they are.
    return Check("authorship: tracked files", not findings,
                 detail=(f"{len(entries)} tracked entries, "
                         f"{len(STRONG_NAMES)} strong / "
                         f"{len(UNAMBIGUOUS_NAMES)} product / "
                         f"{len(AMBIGUOUS_NAMES)} common-word / "
                         f"{len(VENDOR_NAMES)} vendor digests"),
                 findings=findings)


def _all_blob_paths(repo: Path) -> dict[str, set[str]]:
    """blob sha -> every path it has ever occupied, in two processes.

    Two sources, because neither alone is sufficient:

    * `rev-list --objects --all` is the authoritative set of reachable blobs,
      but it reports each object **once** with whichever path it reached first.
      A file renamed to an exempt path is listed only under the exempt name,
      and its original name disappears -- which is precisely how a blob gets
      laundered past a path-based exemption.
    * `log --all --raw --no-renames` reports the post-image blob of every
      add/modify in every commit, so a rename shows up as a delete plus an add
      and the original path is recovered.

    The union is complete. Running one `ls-tree` per commit would also be
    complete and costs ~20k process spawns on a 10k-commit repo -- minutes on
    Windows, which means the guard gets skipped.
    """
    paths: dict[str, set[str]] = {}

    for line in git("rev-list", "--objects", "--all", cwd=repo).splitlines():
        sha, _, path = line.partition(" ")
        if path:                      # commits and root trees have no path
            paths.setdefault(sha, set()).add(path)

    # --abbrev=40 because -z otherwise shortens the SHAs, and a shortened one
    # never matches the full SHAs rev-list produced -- the pairs would be
    # recorded against keys nothing else uses, and the whole source would
    # silently contribute nothing.
    # --diff-merges=first-parent: a plain `log --raw` prints *no* diff for a
    # merge commit, so a blob introduced only in a merge was invisible here.
    # Combined with rev-list reporting one path per object, that let a blob
    # that also lived at an exempt path be recorded as exempt-only.
    raw = git("-c", "log.showRoot=true", "log", "--all", "--raw", "--no-renames",
              "-z", "--abbrev=40", "--diff-merges=first-parent", "--format=%x00commit", cwd=repo)
    items = raw.split("\0")
    index = 0
    while index < len(items):
        entry = items[index]
        # With -z the metadata and the path are two NUL-separated items. The
        # metadata item is not necessarily *only* the ":" line -- the commit
        # separator from --format lands at the front of the first one, so look
        # at the last line rather than the start of the item. Matching on
        # startswith() here silently matched nothing, which made this whole
        # source contribute zero pairs while looking like it worked.
        last_line = entry.rsplit("\n", 1)[-1]
        if last_line.startswith(":"):
            fields = last_line.split()
            path = items[index + 1] if index + 1 < len(items) else ""
            # :<srcmode> <dstmode> <srcsha> <dstsha> <status>
            if len(fields) >= 4 and path:
                dst = fields[3]
                if dst and set(dst) != {"0"}:
                    # No .strip(). -z output is already an exact path, and
                    # trimming turned the real path "AGENTS.md " into the
                    # exempt "AGENTS.md", dropping the blob from the scan.
                    paths.setdefault(dst, set()).add(path)
            index += 2
            continue
        index += 1

    return paths


def check_history_authorship(repo: Path) -> Check:
    """Every blob in every commit.

    This is the check a working-tree grep cannot do. A file added in commit 3
    and deleted in commit 7 is invisible to the tree and fully present in the
    repository anyone clones.
    """
    commits = [c for c in git("rev-list", "--all", cwd=repo).split() if c]
    if not commits:
        raise GuardError("no commits found -- refusing to report a pass")

    blob_paths = _all_blob_paths(repo)
    findings: list[str] = []

    # Every path any blob has ever occupied, scanned as text. A file named
    # after a product is attribution even if it was deleted three commits
    # ago, and `_all_blob_paths` already has the full set in hand.
    #
    # `findings` is initialised directly above, and that is the whole of a
    # bug worth remembering: this loop was inserted thirteen lines before the
    # list it appends to, so any repository containing an attributing
    # filename raised UnboundLocalError. The guard aborted with exit 1 -- "a
    # check failed" rather than "could not check" -- and the three later
    # checks never ran, so one bad filename suppressed the identity and
    # hygiene checks too. 201 tests passed over it, because the filename
    # tests called the matcher directly and never put a named file in a repo
    # and ran the guard. End-to-end tests for both the tree and history paths
    # are in the suite now.
    for names in sorted(blob_paths.values(), key=sorted):
        for name in sorted(names):
            for label, matched in find_attribution(name):
                findings.append(f"{name}: historical path {label} -- {matched!r}")

    # A blob is exempt only when **every** path it has ever occupied is exempt.
    # Deciding per (blob, path) and marking the blob seen let a rename to an
    # exempt name launder content that also lived at a normal path.
    to_scan: dict[str, str] = {}
    exempt_only = 0
    for sha, names in blob_paths.items():
        outside = sorted(n for n in names if n not in SCAN_EXEMPT_PATHS)
        if not outside:
            exempt_only += 1
            continue
        to_scan[sha] = outside[0]

    oversized = blobs_scanned = trees_skipped = missing = 0
    if to_scan:
        shas = list(to_scan)
        # Streamed, not buffered. Reading the whole batch into memory cost
        # 867 MB for a single 64 MB blob, and a guard that exhausts memory on
        # a committed capture file is a guard that gets skipped.
        proc = subprocess.Popen(
            ["git", "--no-replace-objects", "cat-file", "--batch"],
            cwd=str(repo), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            # DEVNULL, not PIPE: an undrained stderr over 64 KiB would hang
            # this loop for the same reason stdin did.
            stderr=subprocess.DEVNULL, env=_clean_env(),
        )
        assert proc.stdin and proc.stdout

        # Feed stdin from a thread while the main loop drains stdout.
        #
        # Writing the whole list first deadlocks: once git's 64 KiB stdout
        # pipe fills it stops reading stdin, the parent blocks in write(), and
        # neither side moves again. At ~41 bytes per sha that is about 1,600
        # objects -- so it passed on this repo and would have hung after
        # roughly a hundred more commits, in a pre-push hook, with no output.
        def _feed() -> None:
            try:
                assert proc.stdin
                proc.stdin.write(("\n".join(shas) + "\n").encode("utf-8"))
                proc.stdin.close()
            except (BrokenPipeError, OSError, ValueError):
                pass

        writer = threading.Thread(target=_feed, daemon=True)
        writer.start()
        try:
            for sha in shas:
                header = proc.stdout.readline()
                if not header:
                    raise GuardError("unexpected end of cat-file stream")
                fields = header.decode("utf-8", "replace").split()
                if len(fields) < 3:
                    # "<sha> missing" -- the object is not in this repository.
                    # Silently dropping it undercounted the "N blobs scanned"
                    # line a human reads as evidence of coverage.
                    missing += 1
                    findings.append(
                        f"blob {sha[:8]} ({to_scan.get(sha, '?')}): object missing "
                        f"-- not scanned, so not cleared")
                    continue
                try:
                    size = int(fields[2])
                except ValueError as exc:
                    raise GuardError(f"malformed cat-file header: {fields!r}") from exc
                kind = fields[1]
                if size > MAX_BLOB_BYTES:
                    # Drain in chunks rather than read(size): reading it whole
                    # just to reject it keeps peak memory pinned to the
                    # largest blob, which is what the cap exists to avoid.
                    remaining = size
                    while remaining:
                        chunk = proc.stdout.read(min(remaining, 1 << 20))
                        if not chunk:
                            raise GuardError(
                                f"cat-file stream ended early on {sha[:8]}")
                        remaining -= len(chunk)
                    proc.stdout.read(1)
                    if kind == "blob":
                        oversized += 1
                        findings.append(
                            f"blob {sha[:8]} ({to_scan[sha]}): {size} bytes exceeds "
                            f"the {MAX_BLOB_BYTES} scan limit -- not scanned")
                    continue
                body = proc.stdout.read(size)
                if len(body) != size:
                    # A truncated stream (corrupt pack, git OOM) must not be
                    # read as "nothing found".
                    raise GuardError(
                        f"cat-file stream ended early on {sha[:8]}: "
                        f"{len(body)} of {size} bytes")
                proc.stdout.read(1)                       # trailing newline
                # rev-list --objects also yields trees with directory paths.
                # Feeding those through the matcher inflated the "blobs
                # scanned" count the human reads as evidence.
                if kind != "blob":
                    trees_skipped += 1
                    continue
                blobs_scanned += 1
                for label, matched in find_attribution_bytes(body):
                    findings.append(
                        f"blob {sha[:8]} ({to_scan[sha]}): {label} -- {matched!r}")
        finally:
            proc.stdout.close()
            writer.join(timeout=5)
            code = proc.wait()
            # Only raise here if nothing is already propagating -- otherwise
            # "exited 128" masks the more specific "stream ended early".
            if code != 0 and sys.exc_info()[0] is None:
                raise GuardError(f"git cat-file exited {code}")

    return Check(
        "authorship: full history", not findings,
        detail=f"{len(commits)} commits, {blobs_scanned} blobs scanned, "
               f"{trees_skipped} trees, {exempt_only} exempt-path entries"
               + (f", {oversized} oversized" if oversized else "")
               + (f", {missing} missing" if missing else ""),
        findings=findings,
    )


def check_message_authorship(repo: Path) -> Check:
    """Commit messages, trailers, and annotated tag messages."""
    findings: list[str] = []
    raw = git("log", "--all", "--format=%H%x1f%B%x1e", cwd=repo)
    for record in raw.split("\x1e"):
        if not record.strip():
            continue
        sha, _, body = record.partition("\x1f")
        for label, matched in find_attribution(body):
            findings.append(f"{sha.strip()[:8]}: {label} -- {matched!r}")

    # One ref at a time. A tag message is multi-line, so splitting a combined
    # listing on newlines shredded the body and scanned only its first line --
    # which is exactly where a trailer never is.
    tag_names = [t for t in git("for-each-ref", "--format=%(refname:short)",
                                "refs/tags", cwd=repo).split("\n") if t.strip()]
    for name in tag_names:
        contents = git("for-each-ref", "--format=%(contents)",
                       f"refs/tags/{name}", cwd=repo)
        for label, matched in find_attribution(contents):
            findings.append(f"tag {name}: {label} -- {matched!r}")

    return Check("authorship: messages and tags", not findings, findings=findings)


#: The hosting platform's own identity on a commit authored through its web
#: UI. Editing a file in the browser produces a commit whose author is the
#: human and whose committer is the forge -- that is a statement about how
#: the commit was made, not a credit to an assistant, and it cannot be
#: changed without rewriting published history on a public repository.
#:
#: Accepted only behind --allow-forge-committer, and only for the committer
#: field. Making it unconditional would be weakening a check to get a green
#: run, which is the move this whole guard exists to make unnecessary.
FORGE_COMMITTERS = (
    ("github", "noreply@github.com"),
    ("gitlab", "noreply@gitlab.com"),
)


def _is_forge_committer(name: str, email: str) -> bool:
    low_name, low_email = name.strip().casefold(), email.strip().casefold()
    return any(low_name == n and low_email == e for n, e in FORGE_COMMITTERS)


def check_identity(repo: Path, expected_email: str | None,
                   expected_name: str | None,
                   allow_forge_committer: bool = False) -> Check:
    """Author and committer on every commit, name and email, exact match.

    Three ways this was previously beaten, all now closed:
      * only the email was compared, so `an AI <dbogale@uci.edu>` passed;
      * the comparison was a substring test, so
        `bot+dbogale@uci.edu.vendor.example` contained the expected address
        and passed;
      * only the author was read, but `git commit --author=` sets author alone.
    """
    # --default "" so an unset identity exits 0 and reaches the actionable
    # FAIL below, rather than raising and reporting the generic "guard could
    # not run".
    # A list, because one of the sensor repositories has 92 commits under a
    # personal address and 15 under a forge no-reply address -- both the same
    # human, committing from a laptop and from a web UI. A guard that calls
    # that a failure is a guard whose identity check gets passed over, and
    # the alternative "fix" is rewriting published history on a public repo
    # to satisfy a lint. That is not a trade worth making.
    emails = [e.strip().casefold()
              for e in (expected_email
                        or git("config", "--default", "", "user.email",
                               cwd=repo)).split(",")
              if e.strip()]
    email = emails[0] if emails else ""
    name = (expected_name
            or git("config", "--default", "", "user.name", cwd=repo)).strip()
    if not email:
        return Check("identity", False, detail="git config user.email is unset",
                     findings=["set it: git config user.email <you@example.com>"])

    findings: list[str] = []
    raw = git("log", "--all", "--format=%H%x1f%an%x1f%ae%x1f%cn%x1f%ce", cwd=repo)
    seen = 0
    for line in raw.splitlines():
        if not line.strip():
            continue
        seen += 1
        sha, an, ae, cn, ce = (line.split("\x1f") + [""] * 4)[:5]
        if ae.strip().casefold() not in emails:
            findings.append(f"{sha[:8]}: author email is {ae!r}, "
                            f"expected one of {emails!r}")
        forge = (allow_forge_committer
                 and _is_forge_committer(cn, ce)
                 and ae.strip().casefold() in emails)
        if not forge and ce.strip().casefold() not in emails:
            hint = ("" if allow_forge_committer
                    else " (if this is a web-UI commit, "
                         "--allow-forge-committer)")
            findings.append(f"{sha[:8]}: committer email is {ce!r}, "
                            f"expected one of {emails!r}{hint}")
        if name and an.strip().casefold() != name.casefold():
            findings.append(f"{sha[:8]}: author name is {an!r}, expected {name!r}")
        if name and not forge and cn.strip().casefold() != name.casefold():
            findings.append(f"{sha[:8]}: committer name is {cn!r}, "
                            f"expected {name!r}")
        # Not belt and braces: this is the check that matters if the human
        # ever relaxes the exact-name comparison above, and it has to match
        # bare names to do anything at all.
        for who, value in (("author", an), ("committer", cn)):
            for label, matched in find_identity_attribution(value):
                findings.append(f"{sha[:8]}: {who} name {label} -- {matched!r}")
    if not seen:
        raise GuardError("no commits found -- refusing to report a pass")

    shown = " | ".join(emails)
    expected = f"{name} <{shown}>" if name else shown
    return Check("identity", not findings, detail=f"expected {expected}", findings=findings)


# ---------------------------------------------------------------------------
# Hygiene
# ---------------------------------------------------------------------------

def _forbidden(rel: str) -> str | None:
    """Match the path as written, and also with trailing junk removed.

    "server.pem " is a real, distinct path on every filesystem git supports,
    and it must still read as key material.
    """
    for candidate in {rel, rel.rstrip(" ."), rel.rstrip()}:
        for pattern, why in FORBIDDEN_TRACKED:
            if re.search(pattern, candidate, re.IGNORECASE):
                return why
        if candidate.lower().endswith(".log") and not candidate.startswith(LOG_ALLOWED_PREFIX):
            return f"log outside {LOG_ALLOWED_PREFIX}"
    return None


#: Addresses reserved for documentation: RFC 5737, RFC 3849, RFC 9637.
DOCUMENTATION_NETS = tuple(ipaddress.ip_network(n) for n in (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32", "3fff::/20"))


def why_not_made_up(data: bytes) -> str | None:
    """Why these bytes may be a capture of real traffic; None if they are not.

    Every packet must be plain Ethernet and IP between documentation
    addresses, with network card addresses no maker assigned. Other places an
    address could be (IP options, ICMP errors, ARP, IP protocols other than
    TCP, UDP and ping, bytes left over, pcapng) are refused. What TCP, UDP or a
    ping *carries* is not judged: a tunnel inside UDP would pass, and so would
    a real capture with its addresses rewritten.
    """
    order = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">"}.get(data[:4])
    if order is None or len(data) < 24:
        return "not a plain .pcap file"
    if struct.unpack(order + "I", data[20:24])[0] != 1:
        return "not Ethernet"
    at = 24
    number = 0
    while at < len(data):
        number += 1
        if len(data) - at < 16:
            return f"packet {number}: cut short"
        kept, sent = struct.unpack(order + "II", data[at + 8:at + 16])
        frame = data[at + 16:at + 16 + kept]
        at += 16 + kept
        if len(frame) != kept or kept != sent:
            return f"packet {number}: cut short"
        problem = _why_not_made_up_frame(frame)
        if problem:
            return f"packet {number}: {problem}"
    return None if number else "no packets in it"


def _why_not_made_up_frame(frame: bytes) -> str | None:
    if len(frame) < 14 + 20:
        return "cut short"
    # The second-lowest bit of the first byte: "locally administered".
    if not (frame[0] & 2 and frame[6] & 2):
        return "a network card's own address"
    kind, ip = frame[12:14], frame[14:]
    if kind == b"\x08\x00" and ip[0] == 0x45:
        length = struct.unpack("!H", ip[2:4])[0]
        header, protocol, addresses = 20, ip[9], (ip[12:16], ip[16:20])
        later_fragment = struct.unpack("!H", ip[6:8])[0] & 0x1FFF
        ping, echo = 1, (0, 8)
    elif kind == b"\x86\xdd" and ip[0] >> 4 == 6 and len(ip) >= 40:
        length = 40 + struct.unpack("!H", ip[4:6])[0]
        header, protocol, addresses = 40, ip[6], (ip[8:24], ip[24:40])
        later_fragment = 0
        if protocol == 44 and len(ip) >= 48:
            header, protocol = 48, ip[40]
            later_fragment = struct.unpack("!H", ip[42:44])[0] >> 3
        ping, echo = 58, (128, 129)
    else:
        return "not plain IPv4 or IPv6"
    # Ethernet pads a short frame to 60 bytes.
    padded = length < len(ip)
    if not header <= length <= len(ip) or (padded and len(frame) > 60) or any(ip[length:]):
        return "bytes that belong to no packet"
    for raw in addresses:
        address = ipaddress.ip_address(raw)
        if not any(address in net for net in DOCUMENTATION_NETS):
            return f"{address} is not a documentation address"
    if protocol == ping:
        if later_fragment or length == header or ip[header] not in echo:
            return "ICMP other than a ping"
    elif protocol not in (6, 17):
        return f"IP protocol {protocol}, which could hold other addresses"
    return None


def _why_refused(repo: Path, sha: str) -> str | None:
    # A folder, a submodule or a tag can be named like a capture too.
    try:
        size = int(git("cat-file", "-s", sha, cwd=repo))
    except GuardError:
        return "not a file in this repository"
    if size > MAX_BLOB_BYTES:
        return "too large to check"
    done = subprocess.run(["git", "--no-replace-objects", "cat-file", "blob", sha],
                          cwd=str(repo), capture_output=True, env=_clean_env())
    return "not a file" if done.returncode != 0 else why_not_made_up(done.stdout)


def _refused_captures(repo: Path, history: dict[str, set[str]]) -> dict[str, str]:
    """path -> why, for each path that holds, in the index or in any commit, a
    capture that may be real. What is in the index is named first."""
    refused: dict[str, str] = {}
    for record in git("ls-files", "-s", "-z", cwd=repo).split("\0"):
        meta, _, path = record.partition("\t")
        if path and path not in refused and _forbidden(path) == CAPTURE:
            why = _why_refused(repo, meta.split()[1])
            if why:
                refused[path] = f"{CAPTURE} ({why})"
    for sha, names in sorted(history.items()):
        paths = [p for p in names if p not in refused and _forbidden(p) == CAPTURE]
        why = _why_refused(repo, sha) if paths else None
        if why:
            for path in paths:
                refused[path] = f"{CAPTURE} ({why}, in history as {sha[:12]})"
    return refused


def check_tracked_artefacts(repo: Path) -> Check:
    """Working tree and history both.

    A `.pem` or a store full of traffic that was committed and later `git rm`'d
    is still in every clone. Applying "deleted isn't gone" to the authorship
    check but not to key material would be the wrong half.
    """
    history = _all_blob_paths(repo)
    refused = _refused_captures(repo, history)

    def reason(rel: str) -> str | None:
        why = _forbidden(rel)
        return refused.get(rel) if why == CAPTURE else why

    findings: list[str] = []
    tracked = [path for _, path in _tracked_entries(repo)]
    for rel in tracked:
        why = reason(rel)
        if why:
            findings.append(f"tracked now: {rel} -- {why}")

    historical = {p for names in history.values() for p in names}
    for rel in sorted(historical - set(tracked)):
        why = reason(rel)
        if why:
            findings.append(f"in history: {rel} -- {why} (still in every clone)")

    return Check("artefact hygiene", not findings,
                 detail=f"{len(tracked)} tracked, {len(historical)} historical paths",
                 findings=findings)


# ---------------------------------------------------------------------------
# Project checks
# ---------------------------------------------------------------------------

def _run(cmd: list[str], repo: Path) -> tuple[int, str]:
    try:
        result = subprocess.run(cmd, cwd=str(repo), capture_output=True, text=True,
                                encoding="utf-8", errors="replace", timeout=900,
                                # The project checks shell out to tools that
                                # themselves run git; an inherited GIT_DIR
                                # would redirect those too.
                                env=_clean_env())
        return result.returncode, result.stdout + result.stderr
    except FileNotFoundError:
        return 127, f"not found: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 124, "timed out"


def _missing_module(code: int, out: str) -> bool:
    """Only a real failure naming the project's own package counts as absent.

    Gating on the message alone turned any traceback containing the phrase --
    including a genuine rule-parsing error -- into a silent SKIP.
    """
    if code == 0:
        return False
    if "No module named 'soc_core'" in out or "No module named soc_core" in out:
        return True
    # Only our own FileNotFoundError path, not any exit 127 the tool chose.
    return code == 127 and out.startswith("not found: ")


def check_artefact_drift(repo: Path) -> Check:
    """Compiled rule artefacts must match a fresh compile.

    Compiles into a temporary directory and compares bytes. The previous
    version wrote into the repository being inspected, which both mutated the
    tree under review and discarded the compiler's exit status -- a compile
    that crashed reported PASS.
    """
    if (repo / "rules").exists() and not (repo / "rules").is_dir():
        raise GuardError("'rules' exists but is not a directory")
    if not (repo / "rules").is_dir():
        return Check("compiled artefact drift", True, skipped=True,
                     detail="no rules/", not_applicable=True)

    findings: list[str] = []
    with tempfile.TemporaryDirectory() as tmp:
        for args, committed in (
            (["compile", "--target", "socd", "--out"], "socd/rulepack.json"),
            (["export-vectors", "--out"], "socd/vectors.json"),
        ):
            fresh = Path(tmp) / Path(committed).name
            code, out = _run([sys.executable, "-m", "soc_core.detect",
                              *args, str(fresh)], repo)
            if _missing_module(code, out):
                return Check("compiled artefact drift", True, skipped=True,
                             detail="soc_core not installed")
            if code != 0:
                findings.append(f"compiling {committed} failed: "
                                f"{out.strip().splitlines()[-1:]}")
                continue
            on_disk = repo / committed
            if not on_disk.exists():
                findings.append(f"{committed} is missing")
            elif on_disk.read_bytes() != fresh.read_bytes():
                findings.append(f"{committed} differs from a fresh compile")

    return Check("compiled artefact drift", not findings,
                 detail="compiled to a temp dir and compared", findings=findings)


def check_tests(repo: Path) -> Check:
    if (repo / "tests").exists() and not (repo / "tests").is_dir():
        raise GuardError("'tests' exists but is not a directory")
    if not (repo / "tests").is_dir():
        return Check("test suite", True, skipped=True, detail="no tests/",
                     not_applicable=True)
    code, out = _run([sys.executable, "-m", "pytest", "-q"], repo)
    if code == 127 or (code != 0 and "No module named pytest" in out):
        return Check("test suite", True, skipped=True, detail="pytest not installed")
    lines = [l for l in out.strip().splitlines() if l.strip()]
    return Check("test suite", code == 0, detail=lines[-1] if lines else "",
                 findings=[] if code == 0 else lines[-15:])


def check_rules(repo: Path) -> Check:
    if (repo / "rules").exists() and not (repo / "rules").is_dir():
        raise GuardError("'rules' exists but is not a directory")
    if not (repo / "rules").is_dir():
        return Check("rule set", True, skipped=True, detail="no rules/",
                     not_applicable=True)
    findings: list[str] = []
    for args, label in (
        (["validate"], "validate"),
        (["test"], "test"),
        (["falsepositives", "--corpus", "samples/benign.log", "--max-rate", "0.5"],
         "falsepositives"),
    ):
        code, out = _run([sys.executable, "-m", "soc_core.detect", *args], repo)
        if _missing_module(code, out):
            return Check("rule set", True, skipped=True, detail="soc_core not installed")
        if code != 0:
            findings.append(f"soc-sigma {label} failed: {out.strip().splitlines()[-1:]}")
    return Check("rule set", not findings,
                 detail="validate + test + falsepositives", findings=findings)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def _colours() -> tuple[str, str, str, str, str]:
    if os.environ.get("NO_COLOR") or not sys.stdout.isatty():
        return ("",) * 5
    if sys.platform == "win32":
        # Legacy conhost has no VT processing for a Python child unless asked.
        os.system("")
    return "\033[32m", "\033[31m", "\033[33m", "\033[2m", "\033[0m"


def run_checks(repo: Path, quick: bool, expected_email: str | None,
               expected_name: str | None = None,
               allow_forge_committer: bool = False) -> list[Check]:
    assert_repo_is(repo)
    checks = [
        check_tree_authorship(repo),
        check_history_authorship(repo),
        check_message_authorship(repo),
        check_identity(repo, expected_email, expected_name,
                                  allow_forge_committer),
        check_tracked_artefacts(repo),
    ]
    if not quick:
        checks += [check_artefact_drift(repo), check_tests(repo), check_rules(repo)]
    return checks


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--repo", default=str(REPO_ROOT))
    parser.add_argument("--quick", action="store_true",
                        help="authorship, identity and hygiene only")
    parser.add_argument("--email", default=None,
                        help="expected author email; comma-separated for a "
                             "repo whose history legitimately has more than "
                             "one of the human's own addresses")
    parser.add_argument("--name", default=None, help="expected author name")
    parser.add_argument("--allow-forge-committer", action="store_true",
                        help="accept the hosting platform as *committer* on "
                             "commits made through its web UI, when the "
                             "author is still an expected identity. Does not "
                             "relax the author check at all. Off by default: "
                             "a commit this guard cannot account for should "
                             "be seen, not assumed benign")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--allow-skips", action="store_true",
                        help="treat a check that could not run as acceptable "
                             "(default: exit 2, because 'I could not check' "
                             "must not read as 'nothing is wrong')")
    args = parser.parse_args(argv)

    green, red, yellow, dim, reset = _colours()
    repo = Path(args.repo).resolve()

    if shutil.which("git") is None:
        print(f"{red}git not found on PATH{reset}", file=sys.stderr)
        return 2
    if not (repo / ".git").exists():
        print(f"{red}not a git repository: {repo}{reset}", file=sys.stderr)
        return 2

    try:
        checks = run_checks(repo, args.quick, args.email, args.name,
                            args.allow_forge_committer)
    except GuardError as exc:
        payload = {"error": str(exc)}
        print(json.dumps(payload) if args.json
              else f"{red}guard could not run: {exc}{reset}", file=sys.stderr)
        return 2

    unavailable = [c for c in checks
                   if c.skipped and not c.not_applicable and not args.allow_skips]

    if args.json:
        print(json.dumps([{"name": c.name, "status": c.status,
                           "detail": c.detail, "findings": c.findings,
                           "not_applicable": c.not_applicable}
                          for c in checks], indent=2))
        if any(not c.passed and not c.skipped for c in checks):
            return 1
        return 2 if unavailable else 0

    print(f"preflight -- {repo}\n")
    for check in checks:
        colour = {"PASS": green, "FAIL": red, "SKIP": yellow}[check.status]
        print(f"  {colour}{check.status:<4}{reset}  {check.name:<32} {dim}{check.detail}{reset}")
        for finding in check.findings[:20]:
            print(f"        {red}{finding}{reset}")
        if len(check.findings) > 20:
            print(f"        {dim}... and {len(check.findings) - 20} more{reset}")

    failed = [c for c in checks if not c.passed and not c.skipped]
    skipped = [c for c in checks if c.skipped]
    print()
    if skipped:
        print(f"{yellow}{len(skipped)} check(s) skipped{reset} "
              f"{dim}({', '.join(c.name for c in skipped)}){reset}")
    if failed:
        print(f"{red}{len(failed)} check(s) failed -- do not push{reset}")
        return 1
    if unavailable:
        # The docstring promises exit 2 is distinct for exactly this reason,
        # and a missing dev dependency is enough to trigger it -- no adversary
        # required. Reporting "all checks passed" here would be the most
        # ordinary way for this guard to lie.
        print(f"{red}{len(unavailable)} check(s) could not run "
              f"({', '.join(c.name for c in unavailable)}) -- "
              f"install the dev dependencies, or pass --allow-skips if you "
              f"accept the gap{reset}")
        return 2
    print(f"{green}all checks passed{reset}")
    print(f"{dim}Not automated, still yours: confirm repo visibility, review "
          f"`git diff --cached --name-only`, and write the commit message.{reset}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
