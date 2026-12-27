# NetShield Sim: Interactive Network Simulation & Security Dashboard

A browser-based interactive network topology builder, Dijkstra routing animator, fault tolerance lab, and cyber defense simulator built for Computer Networks students.

> **Simulation Honesty:** Everything runs locally inside the browser. No real network or remote device is ever touched.

---

## 🚀 Quick Start (How to Run)

### Option 1: Full-Stack Flask + NetworkX + JSON Backend (Recommended)
```bash
pip install -r requirements.txt
python app.py
```
Then open your browser at **`http://localhost:5000`**.
This serves both the web UI and the Flask REST API (`/api/*`) backed by **NetworkX** Dijkstra routing and **JSON file storage** in `data/store/` (no SQL database required).

To run the automated test suite (routing, fault rerouting, security engine, JSON persistence, and NFR benchmarks):
```bash
python -m unittest discover -s tests -v
```

### Option 2: Frontend-Only Static Server (Offline Fallback Mode)
```bash
python -m http.server 8000
```
Then open your browser at **`http://localhost:8000`** (automatically falls back to in-browser JS Dijkstra and `localStorage`).

---

## 📁 Folder & File Structure

```
Netshield-Sim/
├── app.py                      # Flask entry point serving the web UI and /api/* endpoints
├── index.html                  # Main application shell with CSP and accessible ARIA markup
├── requirements.txt            # Python dependencies (Flask, NetworkX)
├── README.md                   # Setup guide, architectural overview, and feature checklist
├── DESIGN.md                   # Full design system, color tokens, and UI specs
├── backend/
│   ├── __init__.py
│   ├── api.py                  # Flask REST API blueprint (/api/*)
│   ├── routing_engine.py       # NetworkX Dijkstra shortest-path engine & benchmark
│   ├── security_engine.py      # Backend attack evaluation, alert & firewall logic
│   └── storage.py              # Thread-safe JSON file repository & schema validation
├── css/
│   ├── tokens.css              # Design tokens ("Midnight Teal on White", typography, spacing)
│   ├── base.css                # App shell, responsive breakpoints, layout grid
│   ├── components.css          # Buttons, cards, modals, alerts, toasts, tooltips
│   └── canvas.css              # SVG nodes, cables, packet animations, flow dashes
├── js/
│   ├── main.js                 # App orchestrator, event bindings, and panel updates
│   ├── cover.js                # Cover Opening Page: harmonic constellation canvas & transition
│   ├── state.js                # Single source of truth with pub/sub and undo/redo
│   ├── topology.js             # Device placement, cable linking, grid snapping, auto-naming
│   ├── canvas.js               # SVG rendering, pan, zoom (50%-200%), drag-and-drop, context menus
│   ├── routing.js              # In-browser Dijkstra fallback with Binary Min-Heap (<500ms for 100+ nodes)
│   ├── packets.js              # requestAnimationFrame packet engine with mid-flight rerouting
│   ├── faults.js               # Cable cutting, device power toggles, dynamic path recalculation
│   ├── security.js             # DoS Flood & Port Scan simulation, anomaly detection, firewall
│   ├── api.js                  # Flask REST API client adapter with local fallback
│   ├── storage.js              # LocalStorage slots, JSON export/import validation, 5-min autosave
│   ├── default-topology.js     # Built-in fallback copy of the sample Office Network
│   ├── tutorial.js             # 6-step guided walkthrough with spotlight cutouts
│   ├── tooltips.js             # Accessible 400ms hover and keyboard focus tooltips
│   ├── icons.js                # Clean inline SVG icon definitions (24x24, 1.75px stroke)
│   └── utils.js                # Validation (IPv4, names), IDs, geometry, toasts, formatting
├── data/
│   ├── sample-topology.json    # Pre-built 9-device topology with primary & redundant routes
│   └── store/                  # Runtime JSON persistence files (blocked from direct HTTP access)
└── tests/
    └── test_backend.py         # Automated backend, routing, security, and NFR test suite
```

---

## 🔌 Backend REST API (`js/api.js` ↔ `backend/api.py`)

NetShield Sim uses an **Adapter Pattern** in [`js/api.js`](js/api.js) connected to the Flask + NetworkX + JSON backend (`USE_BACKEND: true` by default). When the backend is unreachable (e.g., static server mode), it automatically falls back to in-browser Dijkstra and `localStorage`:
- `GET /api/health` - Backend health & NetworkX version check
- `POST /api/topologies` - Save topology
- `GET /api/topologies/:id` - Load topology
- `GET /api/topologies` - List saved topologies
- `DELETE /api/topologies/:id` - Delete saved topology
- `POST /api/sessions` / `PATCH /api/sessions/:id` - Create & update simulation sessions
- `POST /api/route` / `GET /api/route/benchmark` - NetworkX Dijkstra path computation & benchmark
- `POST /api/attacks` / `POST /api/attacks/:id/stop` - Trigger & stop attack simulations
- `GET /api/alerts` / `POST /api/alerts` / `PATCH /api/alerts/:id` - Manage defense alerts
- `GET /api/firewall` / `POST /api/firewall` / `PATCH /api/firewall/:id` / `DELETE /api/firewall/:id` - Manage firewall rules
- `GET /api/logs` / `POST /api/logs` / `DELETE /api/logs` - Manage system event logs
- `GET /api/packets` / `POST /api/packets` - Manage packet logs

---

## ✨ Feature Checklist (Mapped to Project Requirements)

| Feature | Implementation Details | Status |
|---|---|:---:|
| **Interactive Network Builder** | Add Computer, Router, Server; auto-incremented names & unique IPs; drag with 10px grid snap; Link tool connecting devices with validation; delete via key/toolbar. | ✅ Complete |
| **Undo / Redo (Ctrl+Z / Ctrl+Y)** | Full state snapshots on device add, move, cable link, and delete. | ✅ Complete |
| **Dijkstra Pathfinding** | Binary Min-Heap priority queue (`MinHeap`), pure and testable, computes in <10ms for 100 nodes, benchmark helper included. | ✅ Complete |
| **Packet Animation** | Smooth `requestAnimationFrame` multi-packet transit, speed slider (Slow/Normal/Fast), green arrival pulse, red failure flash. | ✅ Complete |
| **Fault Tolerance & Dynamic Rerouting** | Cut/Restore cables and Switch Off/On devices in Inspector or right-click context menu; mid-flight dynamic rerouting; "Compare Routes" toggle showing old vs new route. | ✅ Complete |
| **Attack Simulation (DoS Flood)** | High-frequency packet stream, pulsing target halo, live traffic meter (RPS), threshold detection (>100 req/s), Critical alert. | ✅ Complete |
| **Attack Simulation (Port Scan)** | Sequential port probes, probed ports counter, Warning alert when >15 ports scanned. | ✅ Complete |
| **Automated Firewall Defense** | Automated detection and blocking with ~2s educational delay; Auto-defense ON/OFF toggle; manual "Block Now" button; rule list with enable/disable toggles. | ✅ Complete |
| **Storage & Persistence** | LocalStorage slot manager, JSON export/import with strict schema validation, 5-minute autosave + `beforeunload` hook. | ✅ Complete |
| **Guided Tutorial** | 6-step interactive walkthrough with SVG spotlight cutouts and coachmarks; reopenable via Help button. | ✅ Complete |
| **Tooltips & Accessibility** | 400ms hover and keyboard focus tooltips on every interactive element; ARIA live regions; WCAG AA contrast; reduced-motion support. | ✅ Complete |
| **Cover Opening Page** | Animated constellation canvas with dynamic teal connections, hero branding, and "Go to Workspace" button + Space/Enter shortcut. | ✅ Complete |
| **Theme: Midnight Teal on White** | "Midnight Teal on White" unified theme with white workspace, midnight navy text, and teal interactive accents. | ✅ Complete |

---

## 🧪 Acceptance Test Verification Walkthrough

1. **Load Example Network:** Click "Load Example" in header. The 9-device Office Network loads with clients on the left, routers in the center, and servers on the right.
2. **Send Packet:** Go to the Routing tab, select `PC-1` → `Server-1`, and click "Send Packet". The packet animates across the primary path (`PC-1 → R1 → R2 → Server-1`, Cost: 7), and a green arrival toast confirms delivery.
3. **Cut Cable & Dynamic Rerouting:** Click the cable between `R1` and `R2`. In the Inspector tab, click "Cut Cable" (or right-click it). It turns red and dashed with an ✕ marker. Click "Send Packet" again: Dijkstra automatically re-routes via `R3` (`PC-1 → R1 → R3 → R4 → Server-1`, Cost: 10).
4. **Trigger Flood Attack:** Go to the Security tab. Select `PC-3` as attacker and `Server-1` as target. Click "Start Attack". Red packets flood the target, the traffic meter spikes past 100 req/s, the target pulses red, and a Critical alert appears. After 2 seconds, automated defense blocks `PC-3` with a shield badge, traffic drops to 0, and the status changes to **Protected**.
5. **Trigger Port Scan:** Select "Port Scan" and click "Start Attack". The ports checked counter increments, amber probe packets travel to the server, and a Warning alert triggers after 15 ports.
6. **Save & Reload:** Click "Save" and save to a slot. Reload the browser page. The topology and autosaved state are restored cleanly.
