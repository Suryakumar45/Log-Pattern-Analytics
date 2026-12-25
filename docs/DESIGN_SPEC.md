# CYBER TRACE v2 · Frontend replacement

## Integrate

Extract at the repository root on `feature/log-pattern-analyzer`. Replace `frontend/index.html`, `frontend/package.json` and the three files in `frontend/src/`. Keep the existing `src/main.jsx`, Vite proxy and FastAPI service. With Node 22 or 24, run the following from the repository root.

```sh
cd frontend
npm install
npm run build
```

Keep the regenerated `frontend/package-lock.json` with your deployment if CI uses `npm ci`. Start the existing FastAPI service after building for hosted mode, or run `npm run dev` alongside FastAPI on port 8000. To rebuild the Docker lab, use `docker compose up --build` from the repository root. A standalone Vite preview requires a reverse proxy for the API and socket.

React 18.3.1, Vite 5 and Three.js 0.171.0 remain. Chart.js 4.4.9 supplies the bar and line charts. Lucide React 0.468.0 supplies controls. Fontsource serves three variable Google Fonts families locally. Three.js loads separately, so the main interface can render before WebGL is ready. Vite reports a chunk-size warning for the renderer. No external font, image, analytics or simulator service is required.

## Identity and controls

The sidebar reads **CYBER TRACE**. The entry title reads **CYBER / TRACE**. The document title and Open Graph title are **CYBER TRACE — Cybersecurity Log Pattern Analyzer**. The Open Graph URL uses the supplied Render hostname. Change that tag for a different deployment. The favicon is inline. All resources load from the app origin.

A new browser profile starts in **Black + Green**. Choosing a theme saves it in `cybertrace-preferences-v2`. Settings → Reset restores defaults. No earlier app preferences are imported. Exports use `cybertrace-report.json` and `cybertrace-alerts.csv`, with `simulation-` inserted after the prefix for local playback.

Press Ctrl+K or ⌘K, or select Search, to navigate the eight pages, open an IP investigation, switch theme or select a log file. Type to filter, move with the arrow keys, confirm with Enter and dismiss with Escape. The dialog searches only in-memory data. No query is sent externally.

## Visual tokens

| Theme | Base | Mesh A | Mesh B | Mesh C | Accent | Highlight | Text | Secondary |
|---|---|---|---|---|---|---|---|---|
| Black + Green (default) | #030807 | #083927 | #024939 | #09261D | #45F39E | #92FFBB | #F1FFF9 | #9DBAB0 |
| Pearl | #F2F5FF | #D2CDFF | #BCE9FF | #FFDCEB | #5946DF | #8675FF | #171F42 | #586581 |
| Mint Fresh | #EFFBF7 | #A6EFDC | #BCE7FA | #E7F7B5 | #007863 | #1BC59C | #123937 | #446766 |
| Sky Corporate | #EEF8FF | #B1DCFF | #ABF0FA | #D6D5FF | #0863BF | #409FFE | #132F54 | #45617D |
| Peach Warm | #FFF6EE | #FFCFBD | #FFE4AB | #FFCADD | #B94329 | #FF9168 | #402336 | #785463 |

- **Background** layers three radial fields at 9% 0%, 96% 10% and 54% 92%, with stops #083927A8, #02493983 and #09261D94. A 150° gradient runs from #07100E through #030807 to #020504. The faint dot grid repeats every 22px. The four light options retain their 128° mesh and frosted white surfaces.
- **Surfaces** use a 132° gradient from #12241FDD through #081411EF to #0B1B16E3, a 1px #8BE8BB2B rim, 22px blur, 140% saturation, 23px corners, 0 12px 32px #0003 shadow and 0 0 18px #09DC8505 glow. The network uses a #44F19645 rim, #071C14EE to #05100DF7 base and a green radial field.
- **Severity** uses Critical #FF506E, High #FF894E, Medium #FFC34B and Low #19C9AF. Their dark-mode pill text uses #FF8197, #FF9F67, #FFCF62 and #58F1D0 respectively. Text accompanies each severity. Decorative strokes on the metrics carry no numeric meaning.
- **Typography** uses Inter at 14px with 1.45 line height. Space Grotesk 700 sets page titles at clamp(26px, 2.25vw, 36px), panel titles at 17px and metric values at clamp(26px, 2.15vw, 34px). JetBrains Mono labels IPs, times, evidence, tags and axes. Node names are 11.5px and addresses 10.5px.
- **Buttons** use 41px height, 13px radius, a 3px base and a 165° #99FFC4 → #43EF9C → #21C982 primary fill. Hover lifts 2px, press moves down 2px and the highlight sweeps for 540ms. Fine pointers pull key actions up to 2.5px per axis over 140ms. Reduced motion disables this effect.
- **Grid** caps the shell at 1780px. Desktop uses 24px outer padding, 232px sidebar, 28px rail gutter, 18px card gaps and 22px panel padding. At 1250px and below these become 16 / 195 / 17 / 14 / 17px. The sidebar becomes a drawer at 1090px or 650px viewport height. The feed stacks below the graph at 890px. At 710px, metrics switch to two columns and cards use 18px radii. Compact density reduces gaps, padding and table row height.

## Charts

Chart.js registers only bar and line controllers with category and linear axes. Severity and HTTP status appear on Detections and Reports. Overview pairs severity with the request timeline. Live Monitor pairs HTTP status with the same timeline. HTTP bars use the active accent. Severity keeps its semantic colors.

- Bars have 8px top corners, a 52px maximum thickness and vertical gradients. In dark mode the fill uses 100%, 80% and 28% opacity at 0%, 64% and 100% height. The line uses a 2.6px stroke, monotone interpolation, 4px points and a 46%-to-transparent fill.
- On entry and when values change, bars grow from zero for 700ms using easeOutQuart. The stagger is 85ms per bar or 40ms per line point, capped at 420ms. A drawing plugin derives each value label from the current animated bar height. A single timed point stays a single point until another minute arrives. Plot height is 186px or 170px at mobile widths.
- Hover, tap or focus a chart and use the left and right arrow keys to inspect the data. Tooltips include the exact category, value and unit. Chart DPR is capped at 2. Reduced motion draws the final values immediately. Horizontal IP and URL meters use a 670ms reveal with 60ms offsets.

## Camera, interaction and motion

The dark scene uses #19CC60 for Attack Simulator, #08BA98 for Normal User, #10B779 for Demo Website, #14D681 for Log Analyzer, #32C773 for Dashboard and #0BB9A1 for SQLite. The five routes use #A1FF65, #1AEAC6, #4DFF9B, #16F17C and #3BDEBD. Packet cores are #D6FFDF with tinted halos. Fog is #03150F. A #20D58D grid at 17.5% opacity sits below the cores. A red shockwave identifies a detection.

- The opening lasts 2200ms. The shield draws over 700ms, the pulse starts at 170ms and lasts 800ms, and the title characters enter at 34ms intervals starting at 140ms. The veil fades from 680 to 1230ms. Panels rise 12px starting at 740ms. KPI cards stagger by 70ms starting at 1180ms. Numbers ease over 540ms. Skip intro or Escape ends the sequence. System reduced motion takes precedence over saved preferences.
- The orthographic camera looks down at 0.62 radians. Intro zoom travels from 0.74× to 1× in 1050ms. Nodes assemble over 700ms with 35ms spacing. Arcs grow from 480 to 1120ms of scene time, with packets starting at 960ms. Drag horizontally to orbit. Click or keyboard-activate a node to ease to 1.115× zoom and scale its core by 1.17×. Reset restores the base camera. The separate rotation control stops camera drift while retaining packet playback.
- The network occupies clamp(355px, 38cqw, 438px) in wide panels. Below 570px of usable panel width the layout changes to two columns and three rows at 482px tall. Screen-space label positions follow projected centers within reserved lanes. Hover a route or node to isolate connected traffic. The alert drawer focuses the Attack Simulator as the **source role**. Its reported IP can differ from the Docker simulator IP.
- The glass shell, lit sphere, icon sprite, floor rings, radial glow and procedural reflection share one WebGL context. Scenario cards use lightweight CSS perspective miniatures. No postprocessing chain or per-card WebGL contexts. Pixel ratio caps are 1.65 desktop and 1.4 compact. Visibility and intersection observers suspend frame scheduling. The renderer targets 60fps on capable hardware. Reduced motion uses on-demand frames and static packets. An SVG and CSS diagram preserves selection without WebGL.
- Visual packet counts track the packet heads currently drawn per route. They do not measure network traffic. Attack speed is 0.375, 0.49 or 0.605 paths per second for low/medium, high or critical severity at 1×. A new or increased finding triggers two shockwaves over 1450ms and a 2100ms callout at the website.

## Data contract and limitations

| Input | Behavior |
|---|---|
| GET /api/health | Startup check, manual refresh and optional 10s live polling. A configured Supabase URL alone does not establish cloud sync. |
| GET /api/analyze/sample | Default source and explicit return from simulation. The backend saves an analysis run. |
| POST /api/analyze/upload | Multipart field `file`, .log / .txt / .gz, maximum 5 MiB. |
| GET /api/live + /ws/live | Initial snapshot plus full replacement reports over same-origin WS or WSS. The first socket frame takes priority over a late HTTP snapshot. Pausing holds the latest frame and Resume applies it. Source changes cancel the previous session. |
| GET /api/history?limit=N | SQLite run summaries for Log Explorer and Reports. Limits 10 / 20 / 40 / 100. Times use the browser's locale. |

**Reading the monitor.** Open Live Monitor and choose Live WebSocket to subscribe. The page keeps the selected source until you switch. There is no raw event or packet endpoint. The feed sorts by the newest available evidence time or locally observed changes, followed by untimed entries. It shows up to 40 findings. The incident queue exposes the remaining findings. The ticker cycles through report evidence. Top URLs count paths in deduplicated excerpts and omit query strings. HTTP totals, risk scores and detection counts come directly from the selected report.

**Rate coverage.** Live minute bins show positive changes in total events after the initial snapshot, assigned to the browser's receipt minute. Resetting the log resets the baseline. A paused interval is attributed to its resume minute. This approximates requests for the lab's HTTP access log. Sample and upload bins use only timed HTTP evidence. Charts show up to 30 bins. The Reports page exports the current JSON and a CSV of detections. Neither file contains invented backend data.

**Simulation.** All six scenarios are local playback. Selecting one disconnects the current source and displays an amber Simulation bar. No server traffic is generated. Counts, ticker, alerts, heatmap and visuals use the same batch. The interval is 3000ms divided by 0.5× / 1× / 1.5× / 2×. Playback retains 180 evidence batches and findings, with cumulative event and status totals. Export filenames identify simulation. End demo returns to Sample. The speed selector never changes server cadence. Settings persist under `cybertrace-preferences-v2`. Detection filtering changes the queue view only.

## Quick release checks

1. At 1120 × 800 and 100% zoom, confirm a 195px sidebar, four aligned metrics, a 266px alert rail and a 594px scene in Live Monitor. The whole document should fit horizontally.
2. At 1440px and with an independent 1120px-wide panel, drag, focus both outer nodes and reset. Confirm six separate labels and a fully visible IP or volume caption. Repeat at 390px with the 364px-wide scene.
3. Verify the default green scene, all five theme previews, Ctrl+K / ⌘K search, chart hover, keyboard tooltips, staggered value changes, reduced motion, Skip intro, keyboard activation, Pause rotation, Reset view and the WebGL-disabled fallback.
4. Verify Sample, a small upload, absent live log, WebSocket pause/resume, scenario restart, IP inspection, history, JSON and CSV. Check that simulation never adds SQLite runs or changes a real report.
5. For frame timing, profile the production build on the intended GPU and phone. Check the 16.7ms frame budget while dragging and verify idle rendering stops off screen.

