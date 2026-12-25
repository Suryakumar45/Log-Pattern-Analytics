# Cybersecurity Log Pattern Analyzer — Improvised Workflow

## Components (4 parts, one system)

1. **Demo target website** — our own local site (login, search, product
   pages) on Apache/Nginx in Docker. This is the site being watched.
2. **Attack simulator** — one-click scenarios run from a separate
   container/IP: normal user, brute force, SQL injection, XSS,
   directory scan, request flooding. Lab only.
3. **Log Analyzer** — FastAPI backend + existing Python detection
   engine + SQLite. Watches logs live; also accepts uploaded logs.
4. **Dashboard** — React: live alerts, 2D stats/charts/tables, one
   3D attack panel (Three.js), reports.

## Runtime workflow (what happens during a demo)

```
Simulator / normal user
        │  HTTP requests (different source IPs)
        ▼
Demo website (Apache/Nginx, Docker)
        │  writes access.log + error.log
        │  app writes auth.log (login success/fail)
        ▼
Live log watcher (tails files, new line = new event)
        ▼
Parser / normaliser (time, IP, user, path, status, user-agent)
        ▼
Detection engine
   ├─ Rules: brute force, SQLi, XSS, traversal, command injection,
   │         probing, scanner tools, flooding
   └─ ML anomaly (Phase 3): unusual volume/hour/behaviour
        ▼
Correlation + threat score per IP (0–100, MITRE ATT&CK mapping)
        ▼
FastAPI + SQLite  ──WebSocket──►  React dashboard (live alert)
        ▼
Analyst action: view evidence → acknowledge/resolve incident →
whitelist or export blocklist → PDF/CSV/JSON report
```

Second input mode: upload a log file downloaded from own cPanel
hosting / VPS / XAMPP → same parser → same dashboard and report.

## Step by step

1. Start everything with one command: `docker compose up`.
2. Open dashboard, log in as analyst.
3. Click a simulator scenario, e.g. **Brute Force**.
4. Simulator sends repeated failed logins to the demo site from its
   own container IP; normal-user traffic runs at the same time.
5. Apache writes each request to `access.log`; the demo app writes
   login results to `auth.log`.
6. Watcher picks up new lines within seconds, parser normalises them.
7. Engine matches the brute-force pattern, correlates access + auth
   events, raises the attacker IP's threat score.
8. Dashboard shows a live High/Critical alert with evidence lines,
   MITRE technique, and recommended fix. Normal user stays clean.
9. Analyst opens the incident, resolves it or exports the blocklist.
10. Export the report (PDF/CSV/JSON) for records / viva.

## Build workflow (development order)

- Phase 1 ✅ Detection engine + sample log + tests + reports.
- Phase 2: FastAPI backend, live log watcher, SQLite, React
  dashboard (2D), upload mode, analyst login.
- Phase 3: Demo website + attack simulator in Docker (separate IPs),
  auth.log correlation, incident actions, blocklist export.
- Phase 4: ML anomaly detection, IP reputation/geolocation,
  precision/recall evaluation, one 3D panel, PDF report.
- Phase 5: Docker Compose one-command run, exe launcher, docs,
  viva demo script. Packaging only after features are proven.

## Safety rules

- Simulate attacks only on our own local demo site. Never on a
  production or third-party website.
- Analyse only logs we own or are authorised to inspect.
- Escape log evidence in the dashboard (log-injection XSS),
  limit upload size/type.
- Detection + recommendation only; no blind auto-blocking.

## Hosting decision for the demo site

- **Primary: local hosting (Docker on the friend's laptop).** Full
  control, real `access.log`, works offline in viva, zero cost, no
  provider rules. This is the main demo environment.
- **Optional: own VPS** (Apache/Nginx, full log access) for a real
  public IP / geolocation demo. Isolated subdomain, fake data only.
- **Not Netlify** — no downloadable `access.log` on normal plans.
- **Avoid shared cPanel hosting for attack simulation** — provider
  WAF/rate-limits can block the simulator, and abusive-looking
  traffic can get the account suspended or affect neighbours.
  cPanel logs are fine for upload-mode analysis only.
- On any hosted copy: only low-rate scenarios (limited brute force,
  SQLi/XSS payloads, small scan). **No flooding/DDoS simulation
  online** — that scenario runs local-only. Cap request rates,
  keep the site unlisted, remove it after the demo.
