#!/usr/bin/env python3
"""
Cybersecurity Log Pattern Analyzer - core engine (v1).

Reads web-server (Apache/Nginx combined) and SSH/auth logs, detects
attack patterns with explainable rules, scores each source IP, and
writes JSON/CSV reports. Standard library only, so it runs anywhere
Python 3.10+ runs and is easy to explain in a viva.

This is a defensive detection tool for logs you own or are authorised
to analyse. It never blocks traffic or touches a live system.
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import unquote_plus

# ---------------------------------------------------------------- events

@dataclass
class Event:
    ip: str
    timestamp: datetime | None = None
    user: str = "-"
    method: str = "-"
    path: str = "-"
    status: int | None = None
    user_agent: str = "-"
    failed_login: bool = False
    source: str = "web"
    raw: str = ""


APACHE_RE = re.compile(
    r'(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<time>[^\]]+)\] '
    r'"(?P<method>[A-Z]+) (?P<path>[^"]*?) HTTP/[^"]*" '
    r'(?P<status>\d{3}) \S+(?: "[^"]*" "(?P<ua>[^"]*)")?'
)
SSH_FAIL_RE = re.compile(
    r'Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+)'
)
SSH_OK_RE = re.compile(
    r'Accepted password for (?P<user>\S+) from (?P<ip>\S+)'
)
SYSLOG_TIME_RE = re.compile(r'^(?P<time>[A-Z][a-z]{2}\s+\d+ \d{2}:\d{2}:\d{2})')


def _parse_apache_time(value: str) -> datetime | None:
    try:
        return datetime.strptime(value, "%d/%b/%Y:%H:%M:%S %z").replace(tzinfo=None)
    except ValueError:
        return None


def _parse_syslog_time(value: str) -> datetime | None:
    try:
        # Syslog has no year; use current year - only relative gaps matter.
        return datetime.strptime(
            f"{datetime.now().year} {value}", "%Y %b %d %H:%M:%S"
        )
    except ValueError:
        return None


def parse_line(line: str) -> Event | None:
    line = line.rstrip("\n")
    if not line.strip():
        return None

    m = APACHE_RE.search(line)
    if m:
        status = int(m.group("status"))
        path = m.group("path")
        return Event(
            ip=m.group("ip"),
            timestamp=_parse_apache_time(m.group("time")),
            user=m.group("user"),
            method=m.group("method"),
            path=path,
            status=status,
            user_agent=m.group("ua") or "-",
            failed_login=status in (401, 403) and "login" in path.lower(),
            source="web",
            raw=line,
        )

    for regex, failed in ((SSH_FAIL_RE, True), (SSH_OK_RE, False)):
        m = regex.search(line)
        if m:
            t = SYSLOG_TIME_RE.search(line)
            return Event(
                ip=m.group("ip"),
                timestamp=_parse_syslog_time(t.group("time")) if t else None,
                user=m.group("user"),
                failed_login=failed,
                source="auth",
                raw=line,
            )
    return None


def parse_file(path: Path) -> tuple[list[Event], int]:
    events, skipped = [], 0
    for line in path.read_text(errors="replace").splitlines():
        event = parse_line(line)
        if event:
            events.append(event)
        elif line.strip():
            skipped += 1
    return events, skipped

# ---------------------------------------------------------------- rules

PAYLOAD_RULES = [
    ("SQL Injection", "Critical", "T1190 Exploit Public-Facing Application",
     re.compile(r"(\bor\b\s+\d+\s*=\s*\d+|union\s+select|'\s*--|;\s*drop\s+table|"
                r"information_schema|sleep\s*\(|benchmark\s*\()", re.I),
     "Use parameterised queries; validate and escape all input."),
    ("Cross-Site Scripting (XSS)", "High", "T1059.007 JavaScript",
     re.compile(r"(<script|javascript:|onerror\s*=|onload\s*=|<svg|<iframe)", re.I),
     "Encode output, sanitise HTML input, deploy a Content-Security-Policy."),
    ("Directory Traversal", "High", "T1083 File and Directory Discovery",
     re.compile(r"(\.\./|\.\.\\|/etc/passwd|/etc/shadow|boot\.ini|win\.ini)", re.I),
     "Canonicalise paths and restrict file access to an allowed directory."),
    ("Command Injection", "Critical", "T1059 Command and Scripting Interpreter",
     re.compile(r"(;\s*(cat|ls|id|whoami|wget|curl|bash|sh)\b|\|\s*(cat|id|whoami)\b|"
                r"`[^`]+`|\$\([^)]+\))", re.I),
     "Never pass user input to a shell; use safe APIs with allow-lists."),
    ("Sensitive File Probing", "Medium", "T1083 File and Directory Discovery",
     re.compile(r"(/\.env\b|/\.git/|wp-admin|wp-login|phpmyadmin|/\.aws/|"
                r"config\.php|backup\.sql|/actuator/)", re.I),
     "Remove sensitive files from the web root; block access at the server."),
]

SCANNER_AGENTS = ("sqlmap", "nikto", "nmap", "masscan", "hydra", "dirbuster",
                  "gobuster", "wpscan", "zgrab")

SEVERITY_WEIGHT = {"Low": 10, "Medium": 25, "High": 45, "Critical": 70}


@dataclass
class Detection:
    attack_type: str
    severity: str
    ip: str
    count: int
    mitre: str
    recommendation: str
    evidence: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {**self.__dict__}


@dataclass
class Config:
    brute_force_threshold: int = 5       # failed logins from one IP
    flood_threshold: int = 100           # requests from one IP in 60 seconds
    probing_threshold: int = 10          # distinct 404 paths from one IP


def _severity_for_count(base: str, count: int, threshold: int) -> str:
    if count >= threshold * 4:
        return "Critical"
    if count >= threshold * 2 and base in ("Low", "Medium"):
        return "High"
    return base


def detect(events: list[Event], cfg: Config = Config()) -> list[Detection]:
    detections: list[Detection] = []
    by_ip: dict[str, list[Event]] = defaultdict(list)
    for e in events:
        by_ip[e.ip].append(e)

    # 1. Payload patterns in the requested path (decoded first, so
    #    %27%20OR%201%3D1 is caught the same as ' OR 1=1).
    for attack, severity, mitre, pattern, advice in PAYLOAD_RULES:
        hits: dict[str, list[Event]] = defaultdict(list)
        for e in events:
            if e.path != "-" and pattern.search(unquote_plus(e.path)):
                hits[e.ip].append(e)
        for ip, evs in hits.items():
            detections.append(Detection(
                attack, severity, ip, len(evs), mitre, advice,
                [e.raw for e in evs[:3]]))

    for ip, evs in by_ip.items():
        # 2. Brute force: repeated failed logins.
        fails = [e for e in evs if e.failed_login]
        if len(fails) >= cfg.brute_force_threshold:
            detections.append(Detection(
                "Brute Force Login", 
                _severity_for_count("High", len(fails), cfg.brute_force_threshold),
                ip, len(fails), "T1110 Brute Force",
                "Rate-limit logins, add lockout/CAPTCHA, enforce MFA.",
                [e.raw for e in fails[:3]]))

        # 3. Flooding: too many requests inside any 60-second window.
        times = sorted(e.timestamp for e in evs if e.timestamp)
        worst = 0
        for i, start in enumerate(times):
            j = i
            while j < len(times) and times[j] - start <= timedelta(seconds=60):
                j += 1
            worst = max(worst, j - i)
        if worst >= cfg.flood_threshold:
            detections.append(Detection(
                "Request Flooding (possible DoS)",
                _severity_for_count("High", worst, cfg.flood_threshold),
                ip, worst, "T1498 Network Denial of Service",
                "Rate-limit per IP at the reverse proxy / WAF; check upstream capacity.",
                [evs[0].raw]))

        # 4. Path probing: many distinct 404s = directory brute-forcing.
        not_found = {e.path for e in evs if e.status == 404}
        if len(not_found) >= cfg.probing_threshold:
            detections.append(Detection(
                "Directory / Path Probing", "Medium", ip, len(not_found),
                "T1595 Active Scanning",
                "Review exposed paths; return uniform errors; alert on scan patterns.",
                sorted(not_found)[:3]))

        # 5. Known scanner user-agents.
        scanners = [e for e in evs
                    if any(s in e.user_agent.lower() for s in SCANNER_AGENTS)]
        if scanners:
            detections.append(Detection(
                "Known Scanner Tool", "Medium", ip, len(scanners),
                "T1595 Active Scanning",
                "Confirm whether this scan was authorised; if not, block and investigate.",
                [e.raw for e in scanners[:3]]))

    order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
    return sorted(detections, key=lambda d: (order[d.severity], -d.count))


def threat_scores(detections: list[Detection]) -> dict[str, dict]:
    """Per-IP score 0-100. Each detection adds its severity weight,
    repeated hits add a little more, total is capped at 100."""
    scores: dict[str, int] = defaultdict(int)
    types: dict[str, set] = defaultdict(set)
    for d in detections:
        scores[d.ip] += SEVERITY_WEIGHT[d.severity] + min(d.count - 1, 10)
        types[d.ip].add(d.attack_type)
    result = {}
    for ip, raw in scores.items():
        score = min(raw, 100)
        level = ("Critical" if score >= 81 else "High" if score >= 61
                 else "Medium" if score >= 31 else "Low")
        result[ip] = {"score": score, "level": level,
                      "attack_types": sorted(types[ip])}
    return dict(sorted(result.items(), key=lambda kv: -kv[1]["score"]))

# ---------------------------------------------------------------- report

def analyse(path: Path, cfg: Config = Config()) -> dict:
    events, skipped = parse_file(path)
    detections = detect(events, cfg)
    return {
        "file": str(path),
        "total_events": len(events),
        "skipped_lines": skipped,
        "unique_ips": len({e.ip for e in events}),
        "status_counts": dict(Counter(str(e.status) for e in events if e.status)),
        "detections": [d.as_dict() for d in detections],
        "threat_scores": threat_scores(detections),
    }


def write_reports(report: dict, out_dir: Path) -> tuple[Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "report.json"
    csv_path = out_dir / "detections.csv"
    json_path.write_text(json.dumps(report, indent=2))
    with csv_path.open("w", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(["attack_type", "severity", "ip", "count", "mitre",
                         "recommendation"])
        for d in report["detections"]:
            writer.writerow([d["attack_type"], d["severity"], d["ip"],
                             d["count"], d["mitre"], d["recommendation"]])
    return json_path, csv_path


def print_summary(report: dict) -> None:
    print(f"Events parsed : {report['total_events']} "
          f"(skipped {report['skipped_lines']} unrecognised lines)")
    print(f"Unique IPs    : {report['unique_ips']}")
    print(f"Detections    : {len(report['detections'])}\n")
    for d in report["detections"]:
        print(f"[{d['severity'].upper():8}] {d['attack_type']} "
              f"from {d['ip']} x{d['count']}  ({d['mitre']})")
    if report["threat_scores"]:
        print("\nThreat score by IP:")
        for ip, s in report["threat_scores"].items():
            print(f"  {ip:18} {s['score']:3}/100 {s['level']:8} "
                  f"{', '.join(s['attack_types'])}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    parser.add_argument("logfile", type=Path)
    parser.add_argument("--out", type=Path, default=Path("reports"))
    parser.add_argument("--brute-force-threshold", type=int, default=5)
    parser.add_argument("--flood-threshold", type=int, default=100)
    parser.add_argument("--probing-threshold", type=int, default=10)
    args = parser.parse_args(argv)

    if not args.logfile.is_file():
        print(f"Log file not found: {args.logfile}", file=sys.stderr)
        return 2
    cfg = Config(args.brute_force_threshold, args.flood_threshold,
                 args.probing_threshold)
    report = analyse(args.logfile, cfg)
    print_summary(report)
    json_path, csv_path = write_reports(report, args.out)
    print(f"\nReports written: {json_path} , {csv_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
