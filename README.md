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
   - Demo website: http://localhost:8080 (login `admin` / `demo1234`)
   - API docs: http://localhost:8000/docs
5. In the dashboard click **Live demo site**, then in a second
   terminal simulate attacks (local lab only):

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

## Community

Questions or want to build together? Join Heaven Society on Discord:
https://discord.com/invite/vpEEbcHrHQ

If this project helped you, please star the repo.
