# NetPulse: Full-Capture Network Traffic Indexing for Security Analytics

[![Platform](https://img.shields.io/badge/Platform-FastAPI%20%7C%20React%20%7C%20OpenSearch-06b6d4.svg)](#)
[![Python](https://img.shields.io/badge/Python-3.12-blue.svg)](https://www.python.org/)
[![React](https://img.shields.io/badge/React-18.3-61dafb.svg)](https://react.dev/)
[![License](https://img.shields.io/badge/License-Proprietary%20SOC-emerald.svg)](#)
[![Build Status](https://img.shields.io/badge/Build-Passing%20(100%25)-brightgreen.svg)](#)

---

## 1. Project Introduction

**NetPulse** is an enterprise-grade Network Security Analytics and Packet Indexing platform engineered for Security Operations Centers (SOCs) and incident response teams. The platform captures, stores, analyzes, indexes, and queries full network packet data (PCAP/PCAPNG) at scale.

Unlike basic flow visualizers or lightweight netflow collectors, NetPulse pairs **lossless PCAP packet storage** with **high-speed OpenSearch metadata indexing**. Analysts can execute complex sub-second queries across multi-gigabyte traffic captures (by IP, protocol, TCP flags, port ranges, DNS queries, and byte length), drill down into raw byte hex streams, monitor conversation velocity across 5-tuple network flows, and detect cyber threats using heuristic rule engines.

---

## 2. Problem Statement & Objectives

### The Problem
Modern network intrusions, advanced persistent threats (APTs), and data exfiltration maneuvers often hide within legitimate protocol streams. Traditional firewalls and NetFlow solutions discard full packet payloads to save disk space, leaving incident responders blind during post-breach digital forensics. Conversely, legacy packet analysis tools like desktop Wireshark become unresponsive when opening captures exceeding several gigabytes and lack multi-user role-based collaboration, automated anomaly triage, or web-accessible APIs.

### Core Objectives
1. **Full-Capture Retention**: Preserve 100% of captured packets in raw PCAP storage without payload truncation.
2. **High-Speed OpenSearch Indexing**: Decouple searchable metadata (IPs, MACs, TTL, TCP flags, DNS queries, TLS SNI, HTTP headers) from raw packet bytes to achieve sub-second query performance.
3. **5-Tuple Flow Aggregation**: Compute bidirectional network conversations, packets-per-second velocity, and flag distribution.
4. **Heuristic Security Analytics**: Automatically detect port scans, SYN floods, connection failure bursts, DNS tunneling/DGA indicators, suspicious port activity, and threat feed IP beacons.
5. **Interactive SOC Console**: Provide an enterprise dark-theme Security Operations Center dashboard with Recharts telemetry, slide-out deep packet inspection, and certified PDF/CSV audit reports.

---

## 3. System Architecture

The platform follows a decoupled microservices architecture with a React Single-Page Application (SPA) frontend, an asynchronous FastAPI ingestion backend, a dual PostgreSQL / OpenSearch indexing layer, and background packet extraction workers.

```mermaid
flowchart TD
    subgraph Client["Presentation Tier (SOC UI)"]
        UI["React 18 + Vite SOC Console"]
        SearchUI["OpenSearch DSL Query Bar"]
        DeepInspect["Packet Hex & Layer Inspector"]
    end

    subgraph Gateway["API & Routing Tier"]
        API["FastAPI High-Performance Engine"]
        AuthMiddleware["JWT Authentication & RBAC Guard"]
    end

    subgraph Processing["Packet Analysis & Detection Engine"]
        CaptureEngine["Scapy Live Sniffer Driver"]
        PcapParser["PcapReader Stream Parser"]
        FlowAgg["5-Tuple Flow Aggregator"]
        DetectionEngine["Heuristic Threat Detection Engine"]
    end

    subgraph Storage["Data & Storage Tier"]
        PCAPStore[("Raw PCAP File Storage")]
        OSCluster[("OpenSearch 2.14 Metadata Cluster")]
        RelationalDB[("PostgreSQL 16 Relational Store")]
    end

    UI -->|REST / JWT| AuthMiddleware
    AuthMiddleware --> API
    API --> CaptureEngine
    API --> PcapParser
    CaptureEngine -->|Write Packets| PCAPStore
    PcapParser -->|Extract Layers| FlowAgg
    PcapParser -->|Run Heuristics| DetectionEngine
    FlowAgg -->|Save Conversations| RelationalDB
    DetectionEngine -->|Trigger Alerts| RelationalDB
    PcapParser -->|Bulk Index Metadata| OSCluster
    SearchUI -->|DSL Search| OSCluster
```

---

## 4. End-to-End Data Flow

The lifecycle of captured packets from ingestion to visualization is represented below:

```mermaid
sequenceDiagram
    autonumber
    actor Analyst as Security Analyst
    participant Frontend as React SOC Console
    participant Backend as FastAPI Backend
    participant Worker as PCAP Streaming Parser
    participant OpenSearch as OpenSearch Index
    participant Database as PostgreSQL DB
    participant Storage as PCAP File Store

    Analyst->>Frontend: Uploads .pcap file or starts live capture
    Frontend->>Backend: POST /api/pcap/upload
    Backend->>Storage: Compute SHA-256 Checksum & Save Raw PCAP
    Backend-->>Frontend: 201 Created (Processing Job Enqueued)
    Backend->>Worker: Dispatch Background Extraction Job
    Worker->>Worker: Stream packets with PcapReader
    Worker->>Worker: Compute 5-Tuple Flows & Threat Heuristics
    Worker->>OpenSearch: Bulk Index Packet Metadata
    Worker->>Database: Save Flow Records & Security Alerts
    Worker->>Database: Mark Job COMPLETED
    Analyst->>Frontend: Executes query (e.g. source_ip:10.0.0.99)
    Frontend->>Backend: POST /api/search/packets
    Backend->>OpenSearch: Execute Query DSL
    OpenSearch-->>Backend: Matching Hits & Packet IDs
    Backend-->>Frontend: Search Results JSON
    Frontend->>Analyst: Displays interactive packet table with Hex inspector
```

---

## 5. Technology Stack

| Layer | Technologies | Role & Purpose |
| :--- | :--- | :--- |
| **Frontend** | React 18, Vite, Tailwind CSS, Material UI, Recharts, Axios, Lucide Icons | Responsive SOC console with dark-mode telemetry and interactive charts |
| **Backend** | Python 3.12, FastAPI, Uvicorn, Scapy, Pydantic v2, ReportLab | Async REST APIs, packet parsing, flow aggregation, detection rules, PDF reporting |
| **Search Engine** | OpenSearch 2.14, opensearch-py | High-speed distributed full-text and structured network packet indexing |
| **Relational DB** | PostgreSQL 16, SQLAlchemy 2.0 (with SQLite fallback) | Users, roles, capture sessions, flow sessions, security alerts, analyst notes |
| **Capture Layer** | Scapy `PcapReader`, `sniff()`, `wrpcap()`, Npcap/WinPcap | Live interface packet sniffing and offline PCAP/PCAPNG ingestion |
| **Deployment** | Docker, Docker Compose, Nginx, Environment Variables | Containerized multi-service deployment with persistent volumes and health checks |

---

## 6. Security Threat Detection Engine (Heuristics)

NetPulse incorporates rule-based heuristics that monitor extracted packet streams without decrypting private user payloads.

```mermaid
flowchart LR
    A["Extracted Packets"] --> B{"Detection Engine Rules"}
    B -->|Distinct Dst Ports >= 15| C["PORT_SCAN (Severity: HIGH)"]
    B -->|SYN Vol >= 100 with No ACK| D["SYN_FLOOD (Severity: CRITICAL)"]
    B -->|Query Length > 45 Chars| E["DNS_ANOMALY (Severity: HIGH)"]
    B -->|Match in Threat Watchlist| F["SUSPICIOUS_IP_ACTIVITY (Severity: CRITICAL)"]
    B -->|Dst Port in 1337, 4444, 31337| G["SUSPICIOUS_PORT_ACTIVITY (Severity: HIGH)"]
    B -->|ICMP Echo Count >= 25| H["ICMP_ANOMALY (Severity: LOW)"]
    B -->|RST Spike >= 30| I["CONNECTION_FAILURE_BURST (Severity: MEDIUM)"]
```

### Detection Descriptions
1. **Port Scanning (`PORT_SCAN`)**: Detects horizontal or vertical scanning where a single source contacts more than 15 unique destination ports within a 60-second window.
2. **SYN Flood (`SYN_FLOOD`)**: Flags excessive TCP SYN packets emitted without corresponding ACK/FIN completion handshakes, indicative of half-open DoS attempts.
3. **Suspicious Ports (`SUSPICIOUS_PORT_ACTIVITY`)**: Flags traffic targeting high-risk backdoor ports including 1337, 31337, 4444 (Metasploit default), 5555, 6667 (IRC botnets), 8888, and 9999.
4. **Threat Feed Watchlist IP (`SUSPICIOUS_IP_ACTIVITY`)**: Correlates traffic with simulated threat intelligence feeds (e.g., test C2 controller `198.51.100.23`).
5. **DNS Tunneling / DGA (`DNS_ANOMALY`)**: Identifies DNS queries exceeding 45 characters in length, characteristic of DNS-based data exfiltration and domain generation algorithms.
6. **ICMP Anomalies (`ICMP_ANOMALY`)**: Alerts on subnet ping sweeps (>25 echo queries) and oversized ICMP payloads (>1000 bytes) indicating covert channels.

---

## 7. Database Entity-Relationship Model

The PostgreSQL relational database manages state, users, and session records:

```mermaid
erDiagram
    USERS ||--o{ CAPTURE_SESSIONS : creates
    USERS ||--o{ PCAP_FILES : uploads
    USERS ||--o{ ALERT_NOTES : writes
    PCAP_FILES ||--o{ PROCESSING_JOBS : triggers
    PCAP_FILES ||--o{ NETWORK_FLOWS : contains
    PCAP_FILES ||--o{ SECURITY_ALERTS : produces
    CAPTURE_SESSIONS ||--o{ NETWORK_FLOWS : contains
    CAPTURE_SESSIONS ||--o{ SECURITY_ALERTS : produces
    SECURITY_ALERTS ||--o{ ALERT_NOTES : has

    USERS {
        int id PK
        string username UK
        string email UK
        string hashed_password
        string full_name
        string role
        boolean is_active
        datetime created_at
        datetime last_login
    }

    PCAP_FILES {
        int id PK
        string filename
        string original_name
        string file_path
        int file_size
        string file_hash
        int packet_count
        int byte_count
        datetime upload_time
        string status
        text error_message
    }

    PROCESSING_JOBS {
        int id PK
        int pcap_file_id FK
        string status
        float progress_percent
        int packets_processed
        int flows_created
        int alerts_generated
        datetime start_time
        datetime completion_time
    }

    NETWORK_FLOWS {
        int id PK
        string flow_id
        int pcap_file_id FK
        string src_ip
        string dst_ip
        int src_port
        int dst_port
        string protocol
        int packet_count
        int byte_count
        float duration_sec
        float avg_packet_size
        float packets_per_sec
        string tcp_flags_summary
    }

    SECURITY_ALERTS {
        int id PK
        string alert_id UK
        int pcap_file_id FK
        string detection_type
        string severity
        string title
        text description
        string src_ip
        string dst_ip
        int dst_port
        datetime timestamp
        json evidence
        string status
        string resolved_by
    }

    ALERT_NOTES {
        int id PK
        int alert_id FK
        int user_id FK
        string author_name
        text note
        datetime created_at
    }
```

---

## 8. OpenSearch Indexing Architecture

The OpenSearch cluster maintains index mappings optimized for network security queries:

### Index: `netpulse-packets`
```json
{
  "mappings": {
    "properties": {
      "packet_id": { "type": "integer" },
      "pcap_file_id": { "type": "integer" },
      "timestamp": { "type": "double" },
      "datetime_iso": { "type": "date" },
      "src_ip": { "type": "ip" },
      "dst_ip": { "type": "ip" },
      "src_port": { "type": "integer" },
      "dst_port": { "type": "integer" },
      "protocol": { "type": "keyword" },
      "packet_length": { "type": "integer" },
      "ttl": { "type": "integer" },
      "tcp_flags": { "type": "keyword" },
      "dns_query": { "type": "text", "fields": { "keyword": { "type": "keyword" } } },
      "http_method": { "type": "keyword" },
      "http_host": { "type": "keyword" },
      "tls_sni": { "type": "keyword" },
      "info": { "type": "text" }
    }
  }
}
```

### Supported Query DSL Examples
Analysts can execute queries using the search bar:
- Search by Source IP: `source_ip:192.168.1.50`
- Search by Port: `destination_port:443`
- Protocol and Port conjunction: `protocol:DNS AND destination_port:53`
- Length threshold: `packet_length:>1000`
- TCP Flags: `tcp_flags:SYN`
- Subnet scan probe: `source_ip:10.0.0.99 AND protocol:TCP`

---

## 9. API Specification

The backend provides complete RESTful endpoints with interactive Swagger UI documentation at `http://localhost:8000/docs`:

### Authentication
- `POST /api/auth/login`: Authenticate operator and receive JWT token.
- `POST /api/auth/register`: Register new analyst account.
- `GET /api/auth/me`: Get active profile and role permissions.

### Live Capture
- `GET /api/interfaces`: Enumerate available network adapters.
- `POST /api/capture/start`: Initiate live capture on selected interface.
- `POST /api/capture/stop`: Terminate active capture and flush PCAP to disk.
- `POST /api/capture/pause`: Temporarily pause packet ingestion.
- `POST /api/capture/resume`: Resume paused packet ingestion.
- `GET /api/capture/status`: Real-time capture counters (packets, bytes, duration).
- `GET /api/capture/sessions`: Retrieve capture session history.

### PCAP Management
- `POST /api/pcap/upload`: Upload `.pcap`, `.pcapng`, or `.cap` file (multipart).
- `GET /api/pcap/files`: List all stored PCAP files and processing statuses.
- `GET /api/pcap/files/{id}/download`: Download raw unmodified PCAP file.
- `DELETE /api/pcap/files/{id}`: Delete PCAP and cascade delete indexed traffic.

### Packet & Flow Inspection
- `GET /api/packets`: List packets with structured filtering and pagination.
- `GET /api/packets/{pcap_id}/{packet_id}`: Deep inspect packet layers and raw hex dump.
- `GET /api/flows`: List bidirectional 5-tuple conversations and throughput velocity.

### Search Engine
- `POST /api/search/packets`: High-speed OpenSearch query execution.
- `GET /api/search/history`: Retrieve recent analyst searches.

### Security Alerts & Triage
- `GET /api/alerts`: Filter alerts by severity, detection type, or IP.
- `PATCH /api/alerts/{id}`: Update alert status (`NEW`, `ACKNOWLEDGED`, `RESOLVED`, `FALSE_POSITIVE`).
- `POST /api/alerts/{id}/notes`: Append timestamped analyst triage observations.
- `GET /api/alerts/{id}/notes`: Retrieve full investigation audit thread.

### Telemetry & Reporting
- `GET /api/analytics/overview`: Aggregate metrics (packets, bytes, flows, alerts).
- `GET /api/analytics/protocols`: Protocol distribution and TCP vs UDP ratio.
- `GET /api/analytics/top-ips`: Top 10 communicating source and destination endpoints.
- `GET /api/analytics/traffic-timeline`: Time-series packet velocity.
- `POST /api/reports/generate`: Compile and publish PDF or CSV security reports.
- `GET /api/reports/download/{filename}`: Download compiled certified audit reports.

---

## 10. Installation & Setup Instructions

### Prerequisites
- **Python**: Version 3.12+ installed
- **Node.js**: Version 20+ installed
- **Docker Desktop** (optional for containerized deployment)

---

### Method A: Local Setup on Windows 11 (Quickstart)

#### 1. Setup Backend
Open PowerShell in the project directory:
```powershell
cd d:\CapstoneProject-1\backend

# Install backend dependencies
python -m pip install -r requirements.txt

# Run automated tests to verify engine
python -m pytest tests/test_backend.py -v

# Generate realistic test PCAP files (Corporate traffic & Attack threats)
python generate_sample_pcaps.py

# Start FastAPI backend server
python -m uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
```

#### 2. Setup Frontend
In a second PowerShell terminal:
```powershell
cd d:\CapstoneProject-1\frontend

# Install dependencies (already built into dist)
npm install

# Start Vite development server
npm run dev
```

Visit **`http://localhost:5173`** (or **`http://localhost:8000`** directly for the unified production app).

---

### Method B: Docker Compose Deployment

To run all 5 services (PostgreSQL, OpenSearch, OpenSearch Dashboards, FastAPI Backend, React Frontend) via Docker:

```bash
docker-compose up --build -d
```

Service URLs:
- **SOC Frontend**: `http://localhost:3000`
- **FastAPI Backend & Swagger**: `http://localhost:8000/docs`
- **OpenSearch Cluster**: `http://localhost:9200`
- **OpenSearch Dashboards**: `http://localhost:5601`

---

## 11. Default Access Credentials

The platform seeds three operational roles out of the box:

| Role | Username | Password | Permissions |
| :--- | :--- | :--- | :--- |
| **Administrator** | `admin` | `Admin@123` | Full access, user management, capture controls, retention settings |
| **Security Analyst** | `analyst` | `Analyst@123` | Live capture, PCAP upload, search, alert triage, reports |
| **Auditor / Viewer** | `viewer` | `Viewer@123` | Read-only dashboards, flow inspection, report generation |

---

## 12. Synthetic Test PCAP Datasets

Pre-generated synthetic PCAP files are located in `backend/data/sample_pcaps/`:
1. **`corporate_normal_traffic.pcap`** (750 packets): Authentic office DNS queries, TLS handshakes, HTTP browsing, and internal communications.
2. **`security_incident_threats.pcap`** (50 packets): Controlled heuristic security anomalies including:
   - Horizontal and vertical port scans from `192.168.10.199` targeting ports 21 through 8443
   - Command & Control beaconing to threat watchlist IP `198.51.100.23`
   - Backdoor listener activity on high-risk port 4444
   - DNS tunneling and DGA query exfiltration
   - Oversized ICMP echo query covert channel

---

## 13. Limitations & Future Enhancements

### Limitations
- **OS Hardware Raw Sockets**: On Windows 11, promiscuous hardware packet capture requires administrator elevation and installed Npcap/WinPcap drivers. When raw drivers are absent, NetPulse provides a realistic packet simulation driver and fully functional offline PCAP upload.
- **TLS Decryption**: By security and privacy design, NetPulse parses TLS Server Name Indication (SNI) and ClientHello metadata without decrypting end-to-end encrypted payloads.

### Future Enhancements
- Integration with Suricata EVE JSON alerts for signature-based intrusion detection.
- Zeek metadata log parsing (conn.log, dns.log, ssl.log).
- Automated PCAP slicing and export of specific flow conversations directly to Wireshark `.pcap` files.

---

## 14. License
Copyright &copy; 2026 NetPulse Security Analytics Platform. Built for Capstone Project Network Security Engineering.
