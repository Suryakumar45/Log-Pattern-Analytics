#!/usr/bin/env python3
"""Attack simulator for the LOCAL demo site only.

Sends normal traffic and controlled attack scenarios to the demo
website inside the Docker lab network, so the analyzer can detect
them in access.log. It refuses non-local / non-lab targets.

Usage:
    python simulator.py normal|brute|sqli|xss|scan|flood|all
"""

from __future__ import annotations

import base64
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

TARGET = os.environ.get("DEMO_URL", "http://demo-site").rstrip("/")
ALLOWED_HOSTS = {"demo-site", "localhost", "127.0.0.1", "::1"}


def _check_target() -> None:
    host = urllib.parse.urlparse(TARGET).hostname or ""
    if host not in ALLOWED_HOSTS:
        raise SystemExit(
            f"Refusing target {TARGET!r}: simulator runs only against the "
            "local Docker demo site (demo-site / localhost)."
        )


def request(path: str, user_agent: str = "Mozilla/5.0", auth: str | None = None) -> int:
    req = urllib.request.Request(TARGET + path, headers={"User-Agent": user_agent})
    if auth:
        token = base64.b64encode(auth.encode()).decode()
        req.add_header("Authorization", f"Basic {token}")
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status
    except urllib.error.HTTPError as e:
        return e.code
    except urllib.error.URLError as e:
        print(f"  ! {path} -> {e.reason}")
        return 0


def normal() -> None:
    for path in ["/", "/products.html", "/search.html?q=keyboard",
                 "/search.html?q=mouse", "/"]:
        print("normal", path, request(path))
        time.sleep(0.3)
    print("normal login", request("/login", auth="admin:demo1234"))


def brute() -> None:
    for i in range(10):
        print("brute try", i + 1,
              request("/login", auth=f"admin:wrongpass{i}"))
        time.sleep(0.2)


def sqli() -> None:
    payloads = ["' OR 1=1--", "' UNION SELECT password FROM users--",
                "1; DROP TABLE users--"]
    for p in payloads:
        path = "/search.html?q=" + urllib.parse.quote(p)
        print("sqli", p, request(path))


def xss() -> None:
    payloads = ["<script>alert(1)</script>", "<svg onload=alert(1)>"]
    for p in payloads:
        path = "/search.html?q=" + urllib.parse.quote(p)
        print("xss", p, request(path))


def scan() -> None:
    paths = ["/admin", "/backup", "/.env", "/wp-admin", "/phpmyadmin",
             "/old", "/test", "/dev", "/private", "/db", "/console",
             "/manager", "/.git/config"]
    for path in paths:
        print("scan", path, request(path, user_agent="sqlmap/1.8"))


def flood() -> None:
    # Local lab only, capped count. Never run flooding online.
    for i in range(120):
        request("/", user_agent="flood-simulator")
    print("flood sent 120 requests")


SCENARIOS = {"normal": normal, "brute": brute, "sqli": sqli,
             "xss": xss, "scan": scan, "flood": flood}


def main() -> int:
    _check_target()
    name = sys.argv[1] if len(sys.argv) > 1 else "all"
    if name == "all":
        for fn in SCENARIOS.values():
            fn()
    elif name in SCENARIOS:
        SCENARIOS[name]()
    else:
        print(__doc__)
        return 2
    print("Done. Check the dashboard Live tab.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
