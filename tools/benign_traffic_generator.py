#!/usr/bin/env python3
"""Generate a benign access-log corpus for measuring precision.

Week 3's headline finding: the inherited signatures fired on six of nine
ordinary requests -- `UNION` matched `/api/credit-unions`, `password=` matched
every login POST, `=http://` matched every OAuth redirect. Nobody had noticed
because both traffic simulators only generate attacks, so the test corpus
measured recall and said nothing about precision.

This generates the other half. Every line here is something a real site
serves, and the set is deliberately **adversarial toward the rules while
staying genuinely benign**: paths containing `union`, `system(`, `onload`,
`select`, `password`, absolute URLs in query parameters, apostrophes in search
terms, percent-encoding, documentation URLs naming attack techniques.

That adversarial intent is the whole value. Random benign noise would pass
trivially and prove nothing.

    python tools/benign_traffic_generator.py --count 2000 > benign.log
    soc-sigma falsepositives --corpus benign.log
"""
from __future__ import annotations

import argparse
import random
import sys
from datetime import datetime, timedelta, timezone

# --------------------------------------------------------------------------
# Paths a real site serves. Grouped by why each one is a trap.
# --------------------------------------------------------------------------

STATIC = [
    "/", "/index.html", "/about", "/contact", "/pricing", "/favicon.ico",
    "/assets/app.{v}.js", "/assets/vendor.{v}.js", "/assets/main.{v}.css",
    "/assets/img/logo.svg", "/assets/fonts/inter-latin.woff2",
    "/robots.txt", "/sitemap.xml", "/.well-known/security.txt",
]

API = [
    "/api/v2/products?category=electronics&page={n}",
    "/api/v2/orders?status=shipped&limit=50",
    "/api/v2/users/{n}/preferences",
    "/api/v2/cart/items",
    "/api/v2/inventory?warehouse=eu-west&in_stock=true",
    "/api/v2/invoices/{n}/download",
    "/api/v2/notifications?unread=1",
    "/health", "/healthz", "/readyz", "/metrics",
]

# Words that collide with SQL keywords. The rule set must survive these.
SQL_ADJACENT = [
    "/api/credit-unions?state=CA",
    "/api/credit-unions/{n}/branches",
    "/products?category=unionized-labor",
    "/blog/2026/class-reunion-photos",
    "/church/communion-times",
    "/docs/guides/select-a-plan",
    "/careers/union-representative",
    "/help/how-to-select-multiple-items",
    "/api/v2/reports?group_by=union_local",
    "/community/reunion-2026",
]

# Words that collide with command-injection and XSS patterns.
CODE_ADJACENT = [
    "/docs/php/system-function-reference",
    "/blog/how-to-use-onload-events",
    "/docs/javascript-guide/event-handlers",
    "/api/v2/systems?region=us-east",
    "/support/system-status",
    "/docs/reference/document-cookie",
    "/kb/article/{n}-scripting-basics",
    "/docs/security/preventing-xss",
    "/docs/security/sql-injection-explained",
    "/assets/js/onload-polyfill.{v}.js",
]

# Legitimate absolute URLs in query parameters. The classic LFI/RFI trap.
URL_PARAMS = [
    "/oauth/authorize?client_id=abc{n}&redirect_uri=https://app.example.com/callback",
    "/oauth/token?grant_type=authorization_code&redirect_uri=https://app.example.com/cb",
    "/link/preview?target=https://news.example.com/article/{n}",
    "/share?url=https://example.com/products/{n}",
    "/auth/saml/acs?RelayState=https://portal.example.com/home",
    "/webhooks/register?callback=https://hooks.example.com/{n}",
    "/api/v2/import?source=https://data.example.com/feed.csv",
]

# Credential-adjacent but entirely ordinary.
AUTH = [
    "/login", "/logout", "/account/settings", "/account/security",
    "/password/reset", "/password/reset/confirm?token=t{n}",
    "/api/v2/session", "/sso/initiate",
]

# Search queries with punctuation that looks like injection.
SEARCH = [
    "/search?q=o'brien",
    "/search?q=it's%20a%20wonderful%20life",
    "/search?q=rock%20%26%20roll",
    "/search?q=100%25%20cotton",
    "/search?q=don't%20stop%20believin'",
    "/search?q=c%2B%2B%20tutorial",
    "/search?q=what%20is%202%20%3C%203",
    "/search?q=mother's%20day%20gifts",
    "/search?q=fish%20%26%20chips",
]

# Paths with dots and slashes that are not traversal.
PATHY = [
    "/files/report.2026.q1.pdf",
    "/downloads/v1.2.3/installer.pkg",
    "/assets/../assets/app.js",   # a real misconfigured front-end emits this
    "/docs/v2/getting-started",
    "/media/2026/09/photo.1234.jpg",
]

POST_PATHS = [
    "/api/v2/orders", "/api/v2/cart/items", "/login", "/api/v2/session",
    "/api/v2/support/tickets", "/graphql",
]

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0 Safari/537.36",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148",
    "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
    "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
    "curl/8.5.0",
    "python-requests/2.32.3",
    "Datadog/Synthetics",
    "kube-probe/1.31",
]

REFERERS = [
    "-", "https://example.com/", "https://example.com/pricing",
    "https://www.google.com/", "https://app.example.com/dashboard",
]

# Realistic client mix: a few browsers doing a lot, many doing a little.
# RFC 5737 documentation ranges, matching both existing simulators.
def _client_pool(rng: random.Random, size: int = 40) -> list[str]:
    blocks = ("192.0.2", "198.51.100", "203.0.113")
    return [f"{rng.choice(blocks)}.{rng.randint(1, 254)}" for _ in range(size)]


WEIGHTS = [
    (STATIC, 34),
    (API, 26),
    (SEARCH, 8),
    (URL_PARAMS, 8),
    (SQL_ADJACENT, 7),
    (CODE_ADJACENT, 7),
    (AUTH, 6),
    (PATHY, 4),
]


def _pick_path(rng: random.Random) -> str:
    population = [group for group, _ in WEIGHTS]
    weights = [weight for _, weight in WEIGHTS]
    group = rng.choices(population, weights=weights, k=1)[0]
    template = rng.choice(group)
    return template.format(n=rng.randint(1, 9999), v=rng.randint(100, 999))


def generate(count: int, seed: int, start: datetime) -> list[str]:
    rng = random.Random(seed)
    clients = _client_pool(rng)
    # Zipf-ish: a handful of clients account for most traffic, as on a real site.
    client_weights = [1 / (i + 1) for i in range(len(clients))]

    lines: list[str] = []
    when = start
    for _ in range(count):
        when += timedelta(milliseconds=rng.randint(50, 900))
        ip = rng.choices(clients, weights=client_weights, k=1)[0]

        if rng.random() < 0.12:
            method, path = "POST", rng.choice(POST_PATHS)
            status = rng.choices([200, 201, 302, 400, 401, 422], [60, 15, 10, 6, 5, 4])[0]
        else:
            method, path = "GET", _pick_path(rng)
            status = rng.choices([200, 304, 301, 404, 500], [72, 16, 5, 6, 1])[0]

        size = 0 if status in (304, 301) else rng.randint(120, 180_000)
        stamp = when.strftime("%d/%b/%Y:%H:%M:%S %z")
        lines.append(
            f'{ip} - - [{stamp}] "{method} {path} HTTP/1.1" '
            f'{status} {size} "{rng.choice(REFERERS)}" "{rng.choice(USER_AGENTS)}"'
        )
    return lines


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--count", type=int, default=2000)
    parser.add_argument("--seed", type=int, default=20260917,
                        help="fixed by default so the corpus is reproducible "
                             "and a false-positive rate is comparable run to run")
    parser.add_argument("--out", default=None, help="write here instead of stdout")
    args = parser.parse_args(argv)

    start = datetime(2026, 9, 17, 9, 0, 0, tzinfo=timezone.utc)
    lines = generate(args.count, args.seed, start)
    text = "\n".join(lines) + "\n"

    if args.out:
        with open(args.out, "w", encoding="utf-8") as handle:
            handle.write(text)
        print(f"wrote {len(lines)} benign requests to {args.out}", file=sys.stderr)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
