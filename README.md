# Cybersecurity Log Pattern Analyzer

A defensive mini-SIEM that reads web-server and SSH/auth logs, detects
attack patterns (brute force, SQL injection, XSS, directory traversal,
command injection, probing, scanner tools, request flooding), scores
each source IP from 0–100, maps findings to MITRE ATT&CK, and exports
JSON/CSV reports with evidence and recommended fixes.

Full roadmap: [docs/PROJECT_PLAN.md](docs/PROJECT_PLAN.md)

## Run the core engine (Phase 1)

Requires Python 3.10+. No external packages.

```bash
python3 src/log_analyzer.py sample_logs/sample.log
```

Reports are written to `reports/report.json` and
`reports/detections.csv`.

Useful options:

```bash
python3 src/log_analyzer.py access.log \
  --brute-force-threshold 5 \
  --flood-threshold 100 \
  --probing-threshold 10
```

## Run tests

```bash
python3 -m unittest discover -s tests -v
```

## Project structure

```
src/log_analyzer.py     parser + detection rules + scoring + reports
sample_logs/sample.log  demo log: normal users + 2 attackers
tests/                  unit tests
docs/PROJECT_PLAN.md    stack, architecture, phases, viva demo story
```

## Scope and safety

Analyse only logs you own or are authorised to inspect. This tool is
detection-only: it does not block IPs, modify servers, or interact
with any live system.

## Full Docker lab (Phase 2) — free, local, offline

Includes demo website (Nginx), attack simulator, FastAPI backend,
React dashboard. No paid hosting. Supabase is optional later for
cloud database/Auth sync; the demo works offline on local SQLite.

### Setup (friend's laptop)

1. Install Docker Desktop (free for personal/education), restart.
2. Unzip this project and open a terminal in its folder.
3. Run:

```bash
docker compose up --build
```

4. Open:
   - Dashboard: http://localhost:3000
   - Attack Simulator website: http://localhost:3001
     (target fixed to the local demo site; it cannot be changed)
   - Demo website (README Generator): http://localhost:8080
     (lab login gate: `admin` / `demo1234`; old demo shop pages are
     under http://localhost:8080/old-demo-shop/)
   - API docs: http://localhost:8000/docs
5. In the dashboard click **Live demo site**, then either run
   scenarios from the Attack Simulator website (port 3001) or, in a
   second terminal, simulate attacks (local lab only):

```bash
docker compose --profile tools run --rm normal-user
docker compose --profile tools run --rm simulator brute
docker compose --profile tools run --rm simulator all
```

6. Watch detections appear live. Stop with `docker compose down`.

Scenarios: `normal`, `brute`, `sqli`, `xss`, `scan`, `flood`, `all`.
The simulator refuses any target except the local demo site.
Never simulate attacks on a real or third-party website, and never
run flooding online.

Workflow and build plan: `docs/WORKFLOW.md`, `docs/PROJECT_PLAN.md`.

### Windows notes

Use PowerShell or Windows Terminal in the project folder; the same
`docker compose` commands work. Docker Desktop must be running
(whale icon steady) before `docker compose up --build`. First build
downloads base images, so it needs internet once; after that the lab
runs offline. If a port is busy, stop the other app using
3000/3001/8000/8080 or change the left-hand port in
`docker-compose.yml`.

### Manual dev fallback (no Docker)

```bash
# terminal 1 - backend (Python 3.10+)
pip install -r backend/requirements.txt
python -m uvicorn backend.app:app --port 8000
# terminal 2 - dashboard (Node 20+)
cd frontend && npm ci && npm run dev   # http://localhost:5173
# terminal 3 - core engine only, no server needed
python3 src/log_analyzer.py sample_logs/sample.log
```

Sample/upload analysis works this way; live demo-site watching and
the attack simulator need the Docker lab.

### Demo-site accounts (optional)

The README Generator demo site's register/login uses Supabase. To
enable it, run `supabase/sql/setup.sql` once in that Supabase
project's SQL Editor. Use a test account only. CYBER TRACE
detection does not depend on this.

## Community

Questions or want to build together? Join Heaven Society on Discord:
https://discord.com/invite/vpEEbcHrHQ

If this project helped you, please star the repo.
