# SafeContain AI 2.0 — Live Telemetry Collection Implementation
## Asynchronous Ingestion, Timestamp Normalization, Duplicate Filtering & Streaming Observability

**Document Classification:** Technical Architecture & Implementation Guide  
**Release:** SafeContain AI 2.0 (Autonomous Cyber Defense)  
**Authors:** Senior Full-Stack Engineer, Lead DevOps Engineer, Systems Analyst  
**Module Location:** `backend/app/connectors/manager.py`  

---

## 1. Architecture Overview

The Live Telemetry Collection service ingests observations continuously or at configured intervals across heterogeneous sensory sources. It enforces:
1. **Data Validation:** Pydantic v2 schemas reject malformed datagrams before they reach internal queues.
2. **Timestamp Normalization:** All vendor timestamps (epoch ms, RFC 3339, Syslog BSD timestamps) are normalized into ISO-8601 UTC.
3. **Duplicate Event Prevention:** SHA-256 hash signatures over `(connector_id, src_ip, dst_ip, port, event_type, 1-sec window)` reject duplicate flow records from overlapping network mirrors.
4. **Decoupled Buffer:** In-memory `asyncio.Queue` (capacity: 10,000 events) guarantees that socket listeners never block on database writes.
5. **Collector Health Tracking:** Tracks `consecutive_failures`, `bytes_received`, `collection_latency_ms`, and last-seen timestamps.

---

## 2. Telemetry Processing Pipeline

```
Raw Network Datagram (Syslog / NetFlow / Agent JSON)
                       │
                       ▼
            [1. Schema Validation]
            • Rejects invalid IPs & truncated headers
                       │
                       ▼
          [2. Timestamp Normalization]
          • Converts all formats to ISO-8601 UTC
                       │
                       ▼
          [3. Deduplication Hash Check]
          • SHA-256(conn + src + dst + port + type)
                       │
                       ▼
            [4. Asynchronous Queue]
            • 10,000-event circular memory buffer
                       │
                       ▼
          [5. Live Metrics Computation]
          • EPS, latency, online/offline counters
                       │
                       ▼
      [6. Dispatch to Asset Discovery & WebSocket]
```

---

## 3. Operational Telemetry Metrics

The dashboard telemetry metrics widget receives real-time updates via `GET /api/v1/infrastructure/telemetry/metrics` and the WebSocket endpoint:
- **Total Events Received:** Cumulative count of valid processed telemetry observations.
- **Events per Second (EPS):** Rolling throughput calculated over active collection window.
- **Online vs. Offline Devices:** Active assets observed within the last 300 seconds vs. inactive nodes.
- **Newly Discovered Assets:** Devices identified through automated network exploration.
- **Collector Health Ratio:** Proportion of operational connectors ($\text{Active} / \text{Total}$).
- **Average Collection Latency:** Microsecond-to-millisecond round-trip collection latency.
