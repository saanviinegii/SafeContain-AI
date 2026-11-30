# SafeContain AI 2.0 — Infrastructure Connector Implementation
## Heterogeneous Device Integrations, Telemetry Collectors & Connector Management Plane

**Document Classification:** Technical Architecture & Implementation Guide  
**Release:** SafeContain AI 2.0 (Autonomous Cyber Defense)  
**Authors:** Senior Full-Stack Engineer, Network Security Architect, Autonomous Systems Specialist  
**Module Location:** `backend/app/connectors/`  

---

## 1. Executive Summary & Design Principles

SafeContain AI 2.0 transitions the platform from a passive file-ingesting tool to an **autonomous, telemetry-driven cyber defense platform**. Crucially, physical networking hardware is **not mandatory**: SafeContain AI 2.0 supports real virtual appliances (pfSense, VyOS, Arista EOS, Linux/Windows virtual machines) alongside real physical infrastructure and external security platforms (Splunk SIEM, CrowdStrike Falcon EDR).

### Core Design Principles:
1. **Protocol Heterogeneity:** Supports standard enterprise protocols without requiring proprietary hardware agents:
   - Syslog RFC 5424 (UDP/TCP 514) for firewalls and Linux endpoints.
   - NetFlow v9 & IPFIX (UDP 2055) for routers and virtual gateways.
   - SNMPv3 USM (UDP 161/162) with AuthPriv (SHA/AES) for switches and routers.
   - Agent REST / Webhook over TLS for Windows and Linux endpoints.
   - REST API polling / HTTP Event Collector (HEC) for SIEM and EDR platforms.
2. **Graceful Degradation:** If any connector is temporarily offline or unconfigured, it is explicitly labeled `OFFLINE` or `UNCONFIGURED` without crashing the platform.
3. **Least-Privilege Security:** Scoped allowlists (`authorized_scope`) restrict active collection to pre-approved subnets.

---

## 2. Supported Device Connectors & Telemetry Specifications

| Connector ID | Name & Device Classification | Native Protocol | Default Port | Telemetry Schema & Payload Details | Status |
|:---|:---|:---|:---:|:---|:---:|
| `conn-win-corp01` | **Windows Corporate Workstation** (`ENDPOINT_WINDOWS`) | `AGENT_REST` (TLS) | 8443 | Windows Event Logs, process lineage, listening sockets, agent health, user sessions | **ACTIVE** |
| `conn-linux-srv01` | **Ubuntu Linux Production Server** (`ENDPOINT_LINUX`) | `SYSLOG_RFC5424` | 514 | Syslog facility `auth`, `daemon`, `kern`; journald logs; open sockets, listening daemons | **ACTIVE** |
| `conn-pfsense-fw01` | **pfSense Perimeter Firewall** (`FIREWALL`) | `SYSLOG_RFC5424` | 514 | Filterlog CSV/Syslog format: allowed/blocked packets, rule IDs, interfaces, NAT states | **ACTIVE** |
| `conn-vyos-gw01` | **VyOS Core Distribution Router** (`ROUTER`) | `NETFLOW_V9` | 2055 | Bidirectional flow records (src_ip, dst_ip, src_port, dst_port, protocol, bytes, packets) | **ACTIVE** |
| `conn-arista-sw01` | **Arista Aggregation Switch** (`SWITCH`) | `SNMP_V3` | 161 | RFC 1213 MIB-II, ifOperStatus, MAC address forwarding tables (dot1dTpFdbTable), LLDP neighbors | **ACTIVE** |
| `conn-pg-db01` | **PostgreSQL Core Ledger Database** (`DATABASE`) | `REST_API` | 5432 | Connection pools, slow queries, authentication audit events, client source IPs | **ACTIVE** |
| `conn-splunk-siem` | **Splunk Enterprise SIEM Connector** (`SOFTWARE_SIEM`) | `WEBHOOK` | 8088 | High-priority security alerts, correlated anomaly detections, CIM-compliant event objects | **ACTIVE** |
| `conn-crowdstrike-edr`| **CrowdStrike Falcon EDR Connector** (`SOFTWARE_EDR`) | `REST_API` | 443 | Process injection alerts, lateral movement detections, Zero Trust asset risk scores | **ACTIVE** |

---

## 3. Data Models & API Specifications

### 3.1. REST Endpoints (`backend/app/connectors/router.py`)
- `GET /api/v1/infrastructure/connectors`: Retrieves full inventory of registered connectors with live operational states.
- `POST /api/v1/infrastructure/connectors`: Registers or reconfigures an infrastructure connector (requires `ADMIN` role).
- `POST /api/v1/infrastructure/connectors/{id}/sync`: Triggers immediate on-demand telemetry collection.
- `GET /api/v1/infrastructure/telemetry/events`: Fetches normalized recent telemetry events (limit: 1–200).
- `GET /api/v1/infrastructure/telemetry/metrics`: Returns aggregated collection metrics (events/sec, online devices, collector latency).

### 3.2. Asynchronous Decoupled Ingestion Pipeline
Incoming telemetry is pushed into an in-memory `asyncio.Queue` buffer. A background worker normalizes timestamps, validates IP/MAC formats, computes deduplication hashes, and dispatches events to the **Asset Discovery Engine** and **Neo4j Graph Mutator**.

```
[Endpoint / Switch / Router / Firewall]
                  │
                  ▼
   [FastAPI Ingestion Endpoint]
                  │
                  ▼
         [asyncio.Queue Buffer]
                  │
                  ▼
      [Normalization & Deduplication]
                  │
                  ▼
      [Asset Discovery & Neo4j Mutator]
```
