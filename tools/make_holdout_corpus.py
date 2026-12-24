"""Generate a held-out benign corpus for false-positive measurement.

Why a second corpus exists
--------------------------
`samples/benign.log` is a *regression* corpus, not a measurement. 27 of the
54 negative test vectors across `rules/*.yml` appear in it verbatim, because
it was written alongside the rules to pin fixes already made. It is valuable
— it stops a fixed false positive from coming back — but a rate measured
against it says nothing about traffic the rules have not already been tuned
for. Reporting 0.00% from it, as the project did, is circular.

This file generates a corpus from a different starting point: **real-world
URL and user-agent shapes**, enumerated from how production systems actually
address things, with no reference to any rule's keyword or negative list.

The honest caveat
-----------------
A corpus written by someone who has read the rules is not a true holdout, and
calling it one would repeat the original error in a new place. What is
defensible is the *construction rule*, so it is stated plainly and can be
audited against this source:

  Every path below is derived from a documented product, framework or
  protocol convention and is included because real deployments serve it --
  never because of how it interacts with a rule. The shapes were enumerated
  first; what they trip was measured afterwards and deliberately not used to
  edit the list.

That is why some entries here *should* be alarming: `/hydra/oauth2/auth` is a
real Ory Hydra endpoint, `/img?path=https://cdn.example.com/a.png` is the
canonical image-proxy shape, and a docs site genuinely serves
`/kb/rotating-AKIA-prefixed-access-keys`. Those stay in. A corpus pruned of
everything inconvenient measures nothing.

Addresses are RFC 5737 documentation space and hosts are example.com, so
nothing here points at a real system.

Usage:
    python tools/make_holdout_corpus.py > samples/benign-holdout.log
"""

from __future__ import annotations

import datetime as dt
import random

SEED = 20261211  # fixed: the corpus must be byte-identical between runs

# --- Real-world path shapes, grouped by where they come from ---------------
#
# Each group cites the convention it reflects. None was chosen for its effect
# on a rule.

# REST/API versioning, pagination, filtering, sparse fieldsets (JSON:API,
# Stripe, GitHub conventions).
API = [
    "/api/v1/users?page=2&per_page=50",
    "/api/v2/invoices?status=open&expand=customer",
    "/api/v1/orders?fields[order]=id,total&sort=-created_at",
    "/api/v3/search?q=quarterly+report&limit=25&offset=100",
    "/api/v1/events?after=evt_1QX9c2&types[]=charge.succeeded",
    "/api/v2/accounts/acct_1234/balance_transactions",
    "/api/v1/repos/example/widgets/commits?sha=main&since=2026-01-01",
    "/api/v1/projects/42/pipelines?ref=release%2F2.4",
    "/api/v2/metrics/query?query=rate(http_requests_total[5m])",
    "/api/v1/logs?filter=level%3Aerror+AND+service%3Acheckout",
    "/api/v2/users/me/permissions?include=roles,groups",
    "/api/v1/export?format=csv&from=2026-10-01&to=2026-10-31",
]

# OAuth2 / OIDC. Ory Hydra, Keycloak, Auth0 and Okta endpoint shapes.
# `/hydra/...` is Ory Hydra's documented prefix -- a production identity
# server, not a brute-force tool.
AUTH = [
    "/hydra/oauth2/auth?client_id=web&response_type=code&scope=openid",
    "/hydra/oauth2/token",
    "/hydra/userinfo",
    "/hydra/.well-known/openid-configuration",
    "/hydra/admin/clients?limit=100",
    "/oauth2/authorize?client_id=mobile&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb",
    "/realms/example/protocol/openid-connect/token",
    "/realms/example/protocol/openid-connect/certs",
    "/.well-known/oauth-authorization-server",
    "/.well-known/jwks.json",
    "/login/callback?code=4%2F0AfD&state=xyzzy",
    "/auth/session/refresh",
]

# CDN, image proxy and link-preview services. Passing an absolute URL in a
# query parameter is the normal, documented interface for all of these
# (imgproxy, Cloudinary fetch, Next.js image optimiser).
PROXY = [
    "/img?path=https://cdn.example.com/photos/a.png&w=400",
    "/_next/image?url=https%3A%2F%2Fcdn.example.com%2Fhero.jpg&w=1920&q=75",
    "/cdn-cgi/image/width=800/https://assets.example.com/banner.webp",
    "/preview?target=https://news.example.com/article/2026/intro",
    "/unfurl?doc=https://docs.example.com/guide/getting-started",
    "/fetch?page=https://partner.example.com/feed.xml",
    "/thumbnail?file=https://media.example.com/clip.mp4&t=12",
    "/oembed?url=https%3A%2F%2Fvideo.example.com%2Fw%2F8812",
    "/proxy/avatar?src=https://gravatar.example.com/avatar/abc123",
]

# Documentation and knowledge-base sites. Technical writing contains the
# vocabulary of attacks because that is what it documents.
DOCS = [
    "/docs/sql/select-statements",
    "/docs/sql/union-and-union-all",
    "/kb/rotating-AKIA-prefixed-access-keys",
    "/kb/how-to-store-id_rsa-safely",
    "/docs/api/reference#sleep(ms)",
    "/docs/shell/using-system()-in-c",
    "/guides/preventing-sql-injection",
    "/guides/xss-prevention-cheatsheet",
    "/blog/2026/why-we-dropped-etc-passwd-auth",
    "/docs/javascript-guide/event-handlers",
    "/docs/security/path-traversal-explained",
    "/learn/regex/anchors-and-boundaries",
    "/docs/postgres/connection-strings",
    "/docs/jdbc/driver-configuration",
    "/help/articles/what-is-a-reverse-shell",
    "/docs/networking/port-scanning-basics",
]

# Package registries and source hosting.
PACKAGES = [
    "/simple/requests/",
    "/npm/@example%2Fsdk/-/sdk-4.2.1.tgz",
    "/maven2/com/example/core/2.1.0/core-2.1.0.jar",
    "/crates/api/v1/crates/serde/1.0.210/download",
    "/example/widgets/releases/download/v1.4.0/widgets-linux-amd64.tar.gz",
    "/example/widgets/raw/main/scripts/install.sh",
    "/example/widgets/blob/main/src/matcher.rs",
    "/example/widgets/compare/v1.3.0...v1.4.0",
]

# SPA routes, static assets, build output.
APP = [
    "/",
    "/dashboard",
    "/settings/profile",
    "/settings/security/sessions",
    "/billing/invoices/inv_8812",
    "/teams/platform/members",
    "/assets/index-BQrANR_-.js",
    "/assets/index-fcJZx9j6.css",
    "/static/media/logo.4f3a21.svg",
    "/fonts/inter-var.woff2",
    "/favicon.ico",
    "/manifest.webmanifest",
    "/robots.txt",
    "/sitemap.xml",
]

# Monitoring, health and infrastructure endpoints.
OPS = [
    "/healthz",
    "/readyz",
    "/livez",
    "/metrics",
    "/debug/pprof/heap?seconds=30",
    "/-/healthy",
    "/api/v1/query_range?query=up&start=1765000000&end=1765003600&step=60",
    "/status/format=json",
]

# Webhooks and integrations. Vendor names appear in paths; some vendors are
# named after tools that also appear in security tooling.
WEBHOOKS = [
    "/webhooks/stripe",
    "/webhooks/github?installation_id=4412",
    "/integrations/masscan/webhook",
    "/integrations/nmap-reports/callback",
    "/hooks/ci/pipeline-complete?token=redacted",
    "/callbacks/sms/delivery-receipt",
]

# Search queries. Users search for technical terms, including attack names.
SEARCH = [
    "/search?q=how%20to%20use%20system()%20in%20C",
    "/search?q=javascript%3A%20pseudo-protocol",
    "/search?q=union+all+select+example",
    "/search?q=what+is+an+onload+handler",
    "/search?q=etc%2Fpasswd+permissions",
    "/search?q=best+practice+for+id_rsa",
    "/search?q=drop+table+vs+truncate",
    "/search?q=sleep+function+python",
    "/search?q=%3Cscript%3E+tag+explained",
    "/search?q=path+traversal+mitigation",
    "/search?q=cmd+exe+alternatives+powershell",
]

# Internationalised and encoded paths, which exercise the decoder without
# being attacks.
I18N = [
    "/caf%C3%A9/menu",
    "/%E6%96%87%E6%A1%A3/%E5%BC%80%E5%A7%8B",
    "/articles/na%C3%AFve-bayes-expliqu%C3%A9",
    "/produkte/gr%C3%BC%C3%9Fe?lang=de",
    "/search?q=%D0%BF%D1%80%D0%B8%D0%BC%D0%B5%D1%80",
]

# Legitimate relative-path resolution in asset URLs.
RELATIVE = [
    "/assets/../assets/app.js",
    "/static/js/../js/vendor.min.js",
    "/themes/default/../shared/base.css",
]

GROUPS = [API, AUTH, PROXY, DOCS, PACKAGES, APP, OPS, WEBHOOKS, SEARCH, I18N, RELATIVE]

# Real user-agent strings, spread across browsers, mobile, bots and clients.
# The existing corpus has 10 distinct agents; a thin agent set is its own
# blind spot, since several rules can match on the agent field.
AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36 Edg/141.0.0.0",
    "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
    "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
    "Mozilla/5.0 (compatible; YandexBot/3.0; +http://yandex.com/bots)",
    "facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)",
    "Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)",
    "Twitterbot/1.0",
    "Discordbot/2.0; +https://discordapp.com",
    "curl/8.5.0",
    "curl/7.81.0",
    "Wget/1.21.4",
    "python-requests/2.32.3",
    "python-httpx/0.27.2",
    "Go-http-client/2.0",
    "okhttp/4.12.0",
    "axios/1.7.7",
    "node-fetch/3.3.2",
    "PostmanRuntime/7.43.0",
    "Java/21.0.5",
    "aiohttp/3.10.10",
    "Apache-HttpClient/5.4 (Java/21.0.5)",
    "GitHub-Hookshot/abc1234",
    "Stripe/1.0 (+https://stripe.com/docs/webhooks)",
    "Datadog Agent/7.59.0",
    "Prometheus/2.55.1",
    "Grafana/11.3.0",
    "kube-probe/1.31",
    "ELB-HealthChecker/2.0",
    "Amazon CloudFront",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (iPad; CPU OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Safari/604.1",
]

REFERRERS = [
    "-",
    "https://example.com/",
    "https://app.example.com/dashboard",
    "https://docs.example.com/guide/getting-started",
    "https://www.google.com/",
    "https://duckduckgo.com/",
    "https://news.example.com/article/2026/intro",
    "https://partner.example.com/integrations",
]

CLIENTS = (
    [f"192.0.2.{n}" for n in range(1, 60)]
    + [f"198.51.100.{n}" for n in range(1, 60)]
    + [f"203.0.113.{n}" for n in range(1, 60)]
)

METHOD_BY_SHAPE = {"POST": ("/token", "/webhooks/", "/hooks/", "/callbacks/", "/oauth2/token")}


def method_for(path: str, rng: random.Random) -> str:
    for method, markers in METHOD_BY_SHAPE.items():
        if any(marker in path for marker in markers):
            return method
    if path.startswith("/api/") and rng.random() < 0.18:
        return rng.choice(["POST", "PUT", "PATCH", "DELETE"])
    return "GET"


def status_for(path: str, rng: random.Random) -> int:
    if path in ("/favicon.ico", "/robots.txt") and rng.random() < 0.2:
        return 404
    roll = rng.random()
    if roll < 0.80:
        return 200
    if roll < 0.90:
        return 304
    if roll < 0.95:
        return 302
    if roll < 0.98:
        return 404
    return 500


def main(count: int = 1800) -> None:
    rng = random.Random(SEED)
    start = dt.datetime(2026, 11, 3, 8, 0, 0, tzinfo=dt.timezone.utc)

    paths: list[str] = []
    for group in GROUPS:
        paths.extend(group)

    out = []
    for i in range(count):
        path = paths[i % len(paths)] if i < len(paths) else rng.choice(paths)
        when = start + dt.timedelta(seconds=i * rng.randint(1, 4))
        stamp = when.strftime("%d/%b/%Y:%H:%M:%S +0000")
        method = method_for(path, rng)
        status = status_for(path, rng)
        size = 0 if status == 304 else rng.randint(120, 48000)
        out.append(
            f'{rng.choice(CLIENTS)} - - [{stamp}] "{method} {path} HTTP/1.1" '
            f'{status} {size} "{rng.choice(REFERRERS)}" "{rng.choice(AGENTS)}"'
        )

    print("\n".join(out))


if __name__ == "__main__":
    main()
