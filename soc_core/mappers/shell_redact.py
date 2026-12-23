"""Remove secrets from a shell command before it is stored.

By pattern, so it can miss a form nobody thought of. The docs say so, and the
raw command stays only in the honeypot's own log, which is deleted on
schedule. In doubt it removes too much: the attack class is worked out from
the full command before this runs.
"""
from __future__ import annotations

import re
from typing import Any, NamedTuple, Optional

from soc_core.mappers.honeypot import _redact_query_secrets

#: Characters of a command kept, and characters examined. Examined is larger
#: so a secret cut in half at the limit is still recognised as one. Bounded
#: because the patterns below run on text an attacker wrote.
MAX_COMMAND_CHARS = 1024
MAX_EXAMINED_CHARS = 2048

#: How far to look for the tool that reads a password. In a longer command
#: there is assumed to be one.
MAX_SEARCHED_CHARS = 8192

MARK = "(redacted)"

#: `(...)` after a `$`, one level of brackets inside it.
_GROUP = r"\((?:[^()]|\([^()]*\))*\)"
#: One shell word: any run of quoted parts, substitutions and bare characters.
#: Each character can be read in one way only, so a failed match stays cheap.
_WORD = (r"""(?:"(?:[^"\\]|\\.)*"|'[^']*'|\$'(?:[^'\\]|\\.)*'"""
         rf"""|\${_GROUP}|`[^`]*`|\\.|(?!\$'|\${_GROUP})[^\s;|&<>"'\\`])+""")

_NOT_END = r"[^|;&\n]*?"

_RULES: tuple[tuple[re.Pattern[str], str], ...] = tuple(
    (re.compile(pattern, re.IGNORECASE), replacement)
    for pattern, replacement in (
        # --password=pw  --password pw  --pass pw  -password pw
        (r"(?<![\w-])(--?(?:[a-z]+-){0,4}(?:password|passwd|passphrase|pass|pwd|secret|token|api-?key))"
         rf"(\s*=\s*|\s+){_WORD}", rf"\1\2{MARK}"),
        # mysql -ppw, mysqldump -ppw, mongo -p pw, redis-cli -a pw
        (rf"\b((?:mysql\w*|mariadb\w*|mongo\w*|psql|smbclient){_NOT_END}\s-p)\s*{_WORD}",
         rf"\1{MARK}"),
        (rf"\b(redis-cli{_NOT_END}\s(?:-a|auth)\s*){_WORD}(?:[ \t]+{_WORD})?", rf"\1{MARK}"),
        (rf"\b(mysqladmin{_NOT_END}\s(?:old-)?password\s+){_WORD}", rf"\1{MARK}"),
        # smbclient -U user%pw
        (r"(\s-U\s*['\"]?[^\s%'\"]+%)[^\s'\"]+", rf"\1{MARK}"),
        # sshpass -ppw, sshpass -p pw, docker login -p pw, plink -pw pw,
        # useradd -p hash, unzip -P pw, 7z -ppw
        (rf"\b((?:sshpass|(?:docker|podman)\s+login|useradd|usermod|adduser|unzip|zip"
         rf"|7z\w?|rar|unrar|ftpget|ftpput|wput|lftp|ncftpget)\b{_NOT_END}\s-p\s*){_WORD}",
         rf"\1{MARK}"),
        (rf"\b((?:plink|pscp)\b{_NOT_END}\s-pw\s+){_WORD}", rf"\1{MARK}"),
        (rf"\b(htpasswd\b{_NOT_END}\s-\w*b\w*\s+{_WORD}\s+{_WORD}\s+){_WORD}", rf"\1{MARK}"),
        (r"\b(openssl\s+passwd\b)[^|;&]*", rf"\1 {MARK}"),
        # passwd root pw, net user admin pw
        (rf"((?:^|[\s;|&(/])(?:passwd|net\s+user)[ \t]+(?!-){_WORD}[ \t]+)(?![<>|;&]){_WORD}",
         rf"\1{MARK}"),
        # curl -u user:pw, curl -su user:pw
        (r"(\s(?:-[a-z]*u|--user|--proxy-user)\s*=?\s*['\"]?[^\s:'\"]+:)[^\s'\"]+", rf"\1{MARK}"),
        # scheme://user:pw@host, https://token@host
        (r"(\b[a-z][a-z0-9+.-]*://[^\s/:@'\"]*:)[^\s/@'\"]+(@)", rf"\1{MARK}\2"),
        (r"(\bhttps?://)[^\s/:@'\"]+(@)", rf"\1{MARK}\2"),
        # "password": "pw" in JSON, quotes possibly escaped by the shell
        (r"""(\\?["'][\w.-]*(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[_-]?key)"""
         r"""[\w.-]*\\?["']\s*:\s*)(\\?["'])(?:(?!\2).)*\2""", rf"\1\2{MARK}\2"),
        # redis: CONFIG SET requirepass pw; SQL: IDENTIFIED BY 'pw',
        # SET PASSWORD = 'pw', PASSWORD('pw')
        (rf"\b(requirepass\s+|masterauth\s+|identified\s+(?:with\s+\S+\s+)?by\s+"
         rf"|set\s+password\b[^=;\n]*=\s*(?!password)){_WORD}", rf"\1{MARK}"),
        (r"\b(password\s*\(\s*)[^)\n]+", rf"\1{MARK}"),
        # aws configure set aws_secret_access_key x
        (rf"(\bconfigure\s+set\s+\S*(?:secret|token|password|key)\S*\s+){_WORD}", rf"\1{MARK}"),
        # Authorization: Basic xxx / Bearer xxx, PRIVATE-TOKEN: xxx, password: pw
        (r"((?:proxy-)?authorization\s*:\s*(?:basic|bearer|token|digest)?\s*)[^\s'\"]+",
         rf"\1{MARK}"),
        (r"((?<![\w-])[\w-]{0,40}(?:key|token|secret|password|passwd|pass|pwd)\s*:\s*)"
         r"(?!\(redacted\))[^\s'\"\\]+", rf"\1{MARK}"),
        # A Telegram bot's token, in the address it reports to
        (r"(\bbot\d{5,20}:)[\w-]{20,}", rf"\1{MARK}"),
        # A crypt() hash, as in /etc/shadow
        (r"\\?\$(?:1|2[abxy]?|5|6|7|y|gy)\\?\$[^\s:'\"]+", MARK),
        # A line that is only user:pw, as chpasswd reads it
        (r"(^[ \t]*[a-z_][\w.-]{0,31}:)(?!//)[^\s]+(?=[ \t]*$)", rf"\1{MARK}"),
    )
)
_USER_LINE = re.compile(_RULES[-1][0].pattern, re.IGNORECASE | re.MULTILINE)


#: Something that takes a password from its input, or a password file being
#: written. `/etc/passwd` on its own is a file, not a tool.
_READS_PASSWORD = re.compile(
    r"(?<!/etc/)\b(?:chpasswd|passwd|smbpasswd|sshpass|cryptpw|mkpasswd|cryptsetup"
    r"|adduser)\b"
    r"|\bsudo\b[^|;&\n]{0,300}?\s(?:-(?-i:\w*S)\b|--stdin)|\bsu\b(?!\.)|-stdin\b"
    r"|(?:>|\btee\b)[^|;&\n]{0,300}/etc/(?:master\.)?(?:passwd|shadow)",
    re.IGNORECASE)

#: Everything handed to a command that prints it, quotes respected.
_PRINTED = re.compile(rf"\b(echo|printf|yes)\b(?:[ \t]+{_WORD})+", re.IGNORECASE)

#: Other ways to feed a password: `<<< pw`, and `A=pw; echo $A`.
_FED = re.compile(rf"(<<<\s*){_WORD}|((?<![\w-])[a-z_]\w{{0,40}}=)({_WORD})", re.IGNORECASE)

_URL_VALUE = re.compile(r"""["']?(?:https?|ftp|tftp)://""", re.IGNORECASE)

#: `<<EOF`, and what the shell calls the end of it.
_HEREDOC = re.compile(r"""(?<!<)<<(-?)[ \t]*(["']?)([A-Za-z_]\w*)\2""")


def _feed(match: re.Match[str]) -> str:
    if match[1]:
        return match[1] + MARK
    # The address malware comes from is what this is all for; its own
    # user:password is removed later.
    return match[0] if _URL_VALUE.match(match[3]) else match[2] + MARK


def _unclosed_quote(text: str) -> Optional[tuple[int, str]]:
    """Where a quote opens that never closes, and which one."""
    start, quote, i = 0, "", 0
    while i < len(text):
        c = text[i]
        if quote == "'":
            quote = "" if c == "'" else quote
        elif c == "\\":
            i += 1
        elif quote:
            quote = "" if c == quote else quote
        elif c in "'\"":
            start, quote = i, c
        elif c == "#" and (i == 0 or text[i - 1] in " \t\n;&|"):
            # A comment: `don't` opens nothing there.
            i = text.find("\n", i)
            if i < 0:
                break
        i += 1
    return (start, quote) if quote else None


def _drop_heredocs(text: str) -> str:
    """Empty every here-document. What follows its end is kept."""
    out, at = [], 0
    for match in _HEREDOC.finditer(text):
        if match.start() < at:
            continue
        line_end = text.find("\n", match.end())
        rest = text[match.end():line_end if line_end >= 0 else len(text)]
        out.append(text[at:match.end()])
        if rest.strip() and not re.match(r"\s*[|;&>)]", rest):
            # Not how a shell reads it, so no telling where it ends.
            out.append(MARK)
            return "".join(out)
        out.append(rest)
        if line_end < 0:
            at = len(text)
            break
        out.append("\n" + MARK)
        close = re.compile(rf"\n[ \t]*{match[3]}\b").search(text, line_end)
        if close is None:
            at = len(text)
            break
        at = close.start()
    return "".join(out) + text[at:]


class OpenText(NamedTuple):
    """Input that a line leaves open for the lines after it."""

    end: str        #: the quote, or the word on the here-document's last line
    heredoc: bool
    hide: bool      #: may hold a password
    lines: int      #: how many more lines to believe it for


def open_input_of(command: str, lines: int = 5) -> Optional[OpenText]:
    """What `command` leaves open, or None. A quote is believed for `lines`
    lines only: a stray apostrophe must not hide the rest of a session."""
    if len(command) > 65536:
        return None
    quote = _unclosed_quote(command)
    if quote:
        return OpenText(quote[1], False, True, lines) if lines > 0 else None
    if "\n" in command:
        return None
    match = _HEREDOC.search(command)
    if match is None:
        return None
    return OpenText(match[3], True, _READS_PASSWORD.search(command) is not None, 200)


def continued_input(line: str, opened: OpenText) -> tuple[Optional[str], Optional[OpenText]]:
    """What of `line` may be shown (None: nothing), and what is open after it."""
    going_on = opened._replace(lines=opened.lines - 1) if opened.lines > 1 else None
    if opened.heredoc:
        if line.strip() == opened.end:
            return "" if opened.hide else line, None
        # Quotes in here open nothing: it is text, not a command. A script
        # being written may feed a password tool in its turn.
        inner = None if opened.hide else open_input_of(line)
        if inner and inner.heredoc and inner.hide:
            return line, inner
        return None if opened.hide else line, going_on
    _, found, rest = line.partition(opened.end)
    if not found:
        return None, going_on
    return rest, open_input_of(rest, opened.lines - 1)


def redact_command(command: Any) -> str:
    """`command` without the secrets its shape gives away, length-limited."""
    if not isinstance(command, str):
        return ""
    text = command[:MAX_EXAMINED_CHARS]
    # The password can be printed several steps before the tool that reads it
    # (`echo root:pw > /tmp/x; chpasswd < /tmp/x`), so with such a tool
    # anywhere on the line, nothing printed is kept.
    feeds = (len(command) > MAX_SEARCHED_CHARS
             or _READS_PASSWORD.search(command) is not None)
    if feeds:
        text = _drop_heredocs(text)
    # A string without an end hides where the next word starts.
    quote = _unclosed_quote(text)
    if quote:
        before = text[:quote[0]]
        if feeds:
            # Or this is where an earlier line's string ends: `pw' | passwd`.
            before = re.sub(r"(?<![^\s])[^\s=|;&]+\Z", MARK, before)
        text = before + MARK
    if feeds:
        text = _PRINTED.sub(rf"\1 {MARK}", text)
        text = _FED.sub(_feed, text)
    for pattern, replacement in _RULES[:-1]:
        text = pattern.sub(replacement, text)
    text = _USER_LINE.sub(_RULES[-1][1], text)
    # NAME=value, where NAME looks like a secret (PASS=x, MYSQL_PWD='x').
    text = re.sub(
        r"(\b\w*(?:pass|pwd|secret|token|api_?key)\w*=)(?!\(redacted\))" + _WORD,
        rf"\1{MARK}", text, flags=re.IGNORECASE)
    # Query strings inside URLs, with the rules web requests already use.
    text = _redact_query_secrets(text)
    return text[:MAX_COMMAND_CHARS]


def redact_url(url: Any) -> str:
    return redact_command(url)
