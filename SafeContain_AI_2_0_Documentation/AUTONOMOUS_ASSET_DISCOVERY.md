# SafeContain AI 2.0 — Autonomous Asset Discovery Implementation
## Multi-Key Identity Resolution, Entity Deduplication & Dynamic Asset Profiling

**Document Classification:** Technical Architecture & Implementation Guide  
**Release:** SafeContain AI 2.0 (Autonomous Cyber Defense)  
**Authors:** Principal Cybersecurity Architect, Graph Database Architect  
**Module Location:** `backend/app/connectors/discovery.py`  

---

## 1. The Dynamic Identification Challenge

In modern enterprise networks, naive asset discovery systems that key exclusively on IP addresses fail catastrophically:
- DHCP address reassignment creates duplicate nodes for the same physical endpoint.
- Multi-homed servers (servers with multiple network interfaces or VLANs) appear as multiple independent systems.
- Transient containers and virtual machines pollute the persistent graph topology.

To solve this, SafeContain AI 2.0 implements a **Multi-Key 4-Tier Identity Resolution Hierarchy**:

$$\text{Tier 1: Hardware UUID} \succ \text{Tier 2: Primary MAC Address} \succ \text{Tier 3: Domain SID / Hostname} \succ \text{Tier 4: IPv4 / IPv6 Address}$$

---

## 2. Identity Resolution Workflow

When a telemetry event arrives from an endpoint, network switch, or firewall:

1. **Tier 1 (UUID Match):** Checks if the event contains a BIOS/Hardware UUID (`hardware_uuid`). If matched against known assets, the asset is updated immediately.
2. **Tier 2 (MAC Match):** If UUID is unavailable, the primary NIC MAC address is matched (normalized to lowercase colon-separated format `aa:bb:cc:dd:ee:ff`).
3. **Tier 3 (Hostname Match):** If MAC is unavailable, the fully qualified domain name (FQDN) or static NetBIOS hostname is evaluated.
4. **Tier 4 (IP Match):** If only an IP address is present, the engine resolves the active lease. If an existing asset previously owned this IP but has moved, the old asset's `current_ip` is reassigned, and the IP is preserved in `ip_history`.
5. **Entity Creation:** If no tier matches, a new entity ID (`node-auto-xxxxxx`) is generated, initial criticality is inferred from open ports/device type, and the node is merged into Neo4j and NetworkX.

---

## 3. Discovered Asset Profile Attributes

Every discovered asset record maintains:
- `asset_id`: Stable canonical identifier (`node-fw-01`, `node-auto-a1b2c3`).
- `name`: Human-readable device label.
- `device_type`: `ENDPOINT_WINDOWS`, `ENDPOINT_LINUX`, `SWITCH`, `ROUTER`, `FIREWALL`, `SERVER`, `DATABASE`.
- `current_ip`: Active IPv4/IPv6 address.
- `ip_history`: Chronological record of all assigned IP addresses.
- `mac`: Primary hardware MAC address.
- `hostname`: Hostname or DNS FQDN.
- `criticality`: Business impact level (1 to 5).
- `owner`: Responsible organizational unit.
- `os`: Operating system profile.
- `is_online`: Boolean status determined by recent heartbeat observations.
- `confidence`: Epistemic confidence score (0.0 to 1.0).
- `first_seen` & `last_seen`: UTC ISO-8601 timestamps.
