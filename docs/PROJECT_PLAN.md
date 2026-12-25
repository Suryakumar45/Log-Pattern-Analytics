# Cybersecurity Log Pattern Analyzer — Build Plan

Defensive mini-SIEM: collect logs → parse → detect attack patterns →
score risk → alert on a dashboard with evidence and fixes.
For logs the owner is authorised to analyse. Detection only — the
tool never blocks traffic or modifies a live system.

## Recommended stack

| Layer | Choice | Why |
|---|---|---|
| Core engine | Python 3.11+ (stdlib first) | Best log/text handling, easy viva explanation |
| Backend API | FastAPI | Fast, typed, auto docs at `/docs` |
| Database | SQLite → PostgreSQL | Zero setup now, real DB later |
| Frontend | React + Vite + Chart.js | Professional dashboard, live charts |
| ML (phase 3) | scikit-learn Isolation Forest | Anomaly detection beyond fixed rules |
| Live updates | WebSocket | Alerts appear without refreshing |
| Packaging | Docker Compose | One command to run anywhere |

Simpler fallback if time is short: Streamlit dashboard on the same
core engine. The engine does not change either way.

## Architecture

```
Log sources                Engine                     Output
-----------                ------                     ------
Apache/Nginx  ─┐   ┌─ Parser (normalise) ─┐   ┌─ Dashboard (charts, alerts)
SSH/auth logs ─┼─► │  Rule detection      ├─► ├─ Threat score per IP
Uploaded file ─┘   │  ML anomaly (ph.3)   │   ├─ MITRE ATT&CK mapping
                   │  Correlation/scoring │   └─ JSON / CSV / PDF report
                   └──────────────────────┘
```

## Phases

### Phase 1 — Core engine ✅ STARTED (this repo)
- [x] Parse Apache/Nginx combined + SSH auth logs
- [x] Rules: brute force, SQLi, XSS, traversal, command injection,
      sensitive-file probing, path probing, scanner tools, flooding
- [x] Threat score 0–100 per IP, MITRE mapping, recommendations
- [x] JSON + CSV reports, sample log, unit tests
- [ ] More formats: Windows Event Log export, firewall CSV, JSON logs

### Phase 2 — Web application
- [ ] FastAPI: upload log, analyse, list detections, IP detail
- [ ] Store events/detections in SQLite
- [ ] React dashboard: severity cards, attack timeline, top IPs,
      detection table with evidence, filters/search
- [ ] Login for the analyst (hashed passwords, roles)

### Phase 3 — Intelligence
- [ ] Isolation Forest anomaly detection (unusual hour/volume/IP)
- [ ] IP enrichment: geolocation + AbuseIPDB reputation (API key)
- [ ] Correlation: same IP doing scan → brute force → success =
      one Critical incident, not three separate alerts
- [ ] Email/Telegram alert on Critical

### Phase 4 — Live monitoring + polish
- [ ] Watch a log file in real time (tail), WebSocket push to UI
- [ ] PDF report export, Docker Compose, demo dataset + screenshots
- [ ] Documentation: abstract, architecture diagram, viva Q&A

## Demo story for the viva (2 minutes)
1. Upload the sample log → dashboard lights up.
2. One IP is Critical: brute force + SQLi + XSS + traversal.
3. Click the IP → evidence lines, MITRE technique, fix for each.
4. Normal users are not flagged → low false positives.
5. Export the report.

## Risks / honest limits
- Rules catch known patterns; ML phase covers unknown behaviour,
  but neither proves an attack succeeded — it flags for review.
- Encrypted/obfuscated payloads can evade simple patterns; decoding
  before matching (already done for URL-encoding) reduces this.
- Thresholds must be tuned per environment to avoid false alarms.

## Improvised demo model (proposed 2026-12-25, not yet locked)

Ashwin's model: own local website → simulate attacks → take
`access.log` → analyzer → report + visual stats + 3D dashboard.
Verdict: correct base, with these fixes or it looks basic/fake:

1. **Live, not manual.** Analyzer tails `access.log` continuously;
   new line → parse → WebSocket alert in seconds. Manual upload
   stays as second mode for cPanel/hosting logs.
2. **Different attacker IPs.** Localhost attacks all show
   `127.0.0.1`, collapsing per-IP scoring/geolocation. Run target +
   normal-user + attacker in separate Docker containers (or lab-only
   X-Forwarded-For + custom LogFormat, labelled as lab-only because
   that header is spoofable in production).
3. **More than access.log.** POST bodies are not in access.log, so
   add the demo app's own auth log (login success/fail JSON) and
   error.log; correlate sources into one incident.
4. **Not circular.** Include normal-traffic baseline, false-positive
   test, payload variants the rules were not written for, and
   precision/recall on a labelled test set. One-click simulator
   scenarios (normal, brute force, SQLi, XSS, scan, flood) for a
   reproducible viva demo; real tools (Nikto/sqlmap/Hydra) only
   against the local lab, never a production site.
5. **3D capped.** One Three.js panel only (attack globe/network
   graph). All stats/tables stay clean 2D; 3D everywhere reads as a
   game and hides the data.
6. **Response, not just detection.** Incident acknowledge/resolve,
   whitelist, blocklist/firewall-rule export, Critical alert.
   No blind auto-blocking.
7. **Analyzer must not be hackable by its own logs.** Escape log
   evidence in the UI (log-injection XSS), limit upload size/type,
   analyst login.
8. **Scope order:** engine (done) → live watcher + dashboard →
   demo site + simulator → correlation/ML → 3D panel + PDF →
   exe launcher last. Do not build all four sub-projects at once.
