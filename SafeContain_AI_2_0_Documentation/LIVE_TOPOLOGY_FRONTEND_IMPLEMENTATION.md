# SafeContain AI 2.0 — Live Topology Frontend Implementation
## Reactive Cytoscape.js Canvas, Differential WebSocket Mutations & Node Inspector

**Document Classification:** Technical Architecture & Frontend Implementation Guide  
**Release:** SafeContain AI 2.0 (Autonomous Cyber Defense)  
**Authors:** Senior UI/UX Designer, Lead Frontend Engineer  
**Component Location:** `frontend/src/components/CytoscapeGraph.tsx`, `frontend/src/App.tsx`  

---

## 1. Overview & Architecture

The SafeContain AI 2.0 topology visualization is powered by **Cytoscape.js 3.30** wrapped in a reactive React component. To prevent the canvas from flashing, resetting zoom/pan coordinates, or locking the UI thread during high-rate telemetry, the frontend supports **differential element mutations**:
- Nodes and edges are mapped with distinct topological shapes and icons.
- Online/offline status, ML threshold crossings, and attack paths are visually differentiated.
- Tooltips and the right-hand **Node Inspector** display real-time telemetry attributes, IP histories, and security findings.

---

## 2. Topological Node & Edge Visual Standards

### Node Type Palette & Visual Representation:
| Asset / Entity Type | Visual Shape | Default Palette | Border & Accent | Status Icon & Prefix |
|:---|:---:|:---:|:---:|:---:|
| **Crown Jewel Asset** | `diamond` | Amber Gold (`#d97706`) | `#f59e0b` (3px) | 👑 |
| **Threshold Crossed (ML)** | `ellipse` | Crimson Red (`#dc2626`) | `#ef4444` (3.5px) | 🚨 |
| **Compromised Asset** | `ellipse` | Crimson (`#dc2626`) | `#ef4444` (3px) | ⚠️ |
| **Perimeter Firewall** | `round-diamond` | Burnt Orange (`#c2410c`) | `#f97316` (2.5px) | 🛡️ |
| **Core Router** | `octagon` | Deep Cyan (`#0e7490`) | `#06b6d4` (2.5px) | 🔄 |
| **Network Switch** | `round-rectangle` | Deep Teal (`#0f766e`) | `#14b8a6` (2px) | 🔀 |
| **Database Node** | `barrel` | Amber (`#b45309`) | `#f59e0b` (2.5px) | 🗄️ |
| **Server / Host** | `barrel` | Navy Blue (`#1e3a8a`) | `#3b82f6` (2px) | 🖥️ |
| **Endpoint (Win/Linux)** | `round-rectangle` | Slate (`#334155`) | `#64748b` (2px) | 💻 |
| **Business Workflow** | `hexagon` | Deep Purple (`#7c3aed`) | `#a855f7` (2px) | 💼 |
| **User Identity** | `round-rectangle` | Sky Blue (`#0284c7`) | `#38bdf8` (2px) | 👤 |
| **Network Subnet** | `round-rectangle` | Muted Slate (`#475569`) | `#94a3b8` (1.5px) | 🌐 |
| **Vulnerability (CVE)** | `triangle` | Bright Red (`#b91c1c`) | `#ef4444` (2px) | ⚠️ |

### Edge Relationship Styling:
- `COMMUNICATES_WITH`: Solid cyan blue line (`#0284c7`, 2.5px) indicating active packet flow.
- `PROTECTED_BY`: Dashed orange line (`#ea580c`, 2.5px) denoting firewall perimeter inspection.
- `ROUTES_TO`: Solid teal line (`#0d9488`, 2px) indicating layer-3 routing next-hop.
- `RUNS_SERVICE`: Solid indigo line (`#4f46e5`, 1.8px) linking host to listening daemon.
- `EXPOSED_TO`: Thick crimson line (`#dc2626`, 3px) for active attack path exposure.
- `BLOCKED_ACTION`: Faded dashed slate line (`#cbd5e1`, opacity: 0.35) for contained links.

---

## 3. Node Inspector Attributes

When any node is clicked, the Node Inspector surfaces real-time information:
1. **Asset Identity:** Name, Entity ID, Device Type, and Hardware UUID.
2. **Network Address:** Current IP, IP History (DHCP migration trail), MAC, Hostname.
3. **Operational State:** Online / Offline indicator, First Seen, Last Seen timestamp.
4. **Business Context:** Business Criticality (Tier 1–5), Crown Jewel status, Assigned Owner.
5. **AI Risk & Threat Context:** Calibrated compromise probability, TreeSHAP explanation contributors, Active incident clusters.
6. **Attack Path Position:** Distance from compromised ingress, downstream crown jewels threatened.
