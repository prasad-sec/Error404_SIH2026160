# SYSTEM ARCHITECTURE & ENGINEERING SPECIFICATION
## PROJECT RAKSHAK (रक्षक)
### Passive IPsec Cryptographic Intelligence & Forensic Analysis Platform
**National Technical Research Organisation (NTRO) • Problem Statement SIH-26160**

---

## 1. ARCHITECTURAL PHILOSOPHY & PRINCIPLES

Project RAKSHAK is designed around four core architectural tenets:
1. **Decoupled Asynchronous Micro-Architecture:** Separation of the high-speed packet dissection core (Python/Scapy) from the high-frequency presentation layer (React 19/Vite).
2. **Strict Passive Inspection:** No packet injection, TCP RST transmission, or in-line proxying. The engine operates entirely on duplicated traffic from hardware TAPs, mirror ports (SPAN), or offline PCAP dumps.
3. **Thread-Safe State Synchronization:** Concurrency managed via re-entrant locks (`threading.RLock`) to prevent race conditions between sniffing threads and WebSocket broadcast loops.
4. **Resilient Dual-Mode Intelligence:** Seamless switching between cloud-accelerated generative AI (Groq Llama-3.3-70B) and deterministic offline rule bases for air-gapped defense enclaves.

---

## 2. HIGH-LEVEL ARCHITECTURAL BLUEPRINT

```mermaid
flowchart TB
    subgraph DataSources["Data Acquisition Layer"]
        TAP["Hardware Optical TAP / SPAN Port"]
        PCAP["Offline Capture Files (.pcap / .pcapng)"]
        NIC["Host Network Interface Card"]
    end

    subgraph BackendCore["RAKSHAK Backend Engine (FastAPI / Scapy)"]
        direction TB
        Ingest["PCAP Upload Handler\n(/api/analyze-pcap)"]
        Sniffer["Live Sniffer Daemon\n(threading.Thread)"]
        Parser["Passive Dissection Engine\n(ISAKMP / IKEv2 / ESP)"]
        Gate{"IPsec Traffic\nPresent?"}
        Profiler["Non-IPsec L3/L4\nProtocol Profiler"]
        Scorer["NIST SP 800-77r1\nScoring Engine"]
        Classifier["Heuristic Encrypted Traffic\nClassifier (VoIP/Stream/Exfil)"]
        Ticker["1s Rate Ticker\n(PPS Calculation)"]
        Hub["WebSocket Hub\n(/ws/telemetry)"]
        AI["AI Remediation Engine\n(Groq Llama-3.3-70B)"]
        Airgap["Deterministic High-Assurance\nFallback Playbook"]
    end

    subgraph FrontendApp["SOC Dashboard Presentation (React 19 / TypeScript)"]
        direction TB
        Shell["Universal Shell & Nav Drawer"]
        SOC["Live SOC Dashboard\n(Real-Time Activity Graph)"]
        Ingestion["Offline PCAP Ingestion Workspace"]
        Report["Forensic Report Dossier\n(NIST Audit / PDF Export)"]
        AITerminal["Remediation Playbook Terminal"]
    end

    TAP --> NIC
    NIC --> Sniffer
    PCAP --> Ingest
    Sniffer --> Parser
    Ingest --> Parser
    Parser --> Gate
    Gate -- "No (0 IPsec Packets)" --> Profiler
    Gate -- "Yes (IPsec Found)" --> Scorer
    Gate -- "Yes (IPsec Found)" --> Classifier
    Scorer --> AI
    AI -- "Online (Key Present)" --> GroqCloud["Groq Cloud API"]
    AI -- "Airgapped / Offline" --> Airgap
    Sniffer --> Ticker
    Ticker --> Hub
    Hub -.-> SOC
    Profiler --> Ingestion
    Scorer --> Report
    Classifier --> Report
    Airgap --> AITerminal
    GroqCloud --> AITerminal
    Report --> Shell
    SOC --> Shell
```

---

## 3. LAYERED SUBSYSTEM SPECIFICATIONS

### 3.1 Data Acquisition Layer
- **Physical NIC Enumeration:** Implemented in [`backend/services/live_sniffer.py`](file:///c:/Projects_Portfolio/Rakshak%20SIH2026160/backend/services/live_sniffer.py#L23-L92). Discovers host interfaces using Scapy's `conf.ifaces` and `psutil.net_if_stats()`.
- **Intelligent Filter Pipeline:**
  1. Rejects interfaces without active IP addresses.
  2. Filters loopback adapters (`127.0.0.1`, `npf_loopback`).
  3. Rejects APIPA self-assigned addresses (`169.254.x.x`).
  4. Automatically resolves and prioritizes the default physical gateway adapter (Ethernet/Wi-Fi), bypassing virtual interfaces (WSL, VirtualBox, vEthernet).

### 3.2 Backend Forensic Core Layer
- **FastAPI Modular Service (`backend/main.py`, `backend/api/routes.py`):** Provides asynchronous HTTP REST endpoints and a high-efficiency WebSocket telemetry channel.
- **Scapy Dissection Engine (`backend/services/pcap_parser.py`):**
  - **ISAKMP / IKEv1 Layer:** Parses Main Mode and Aggressive Mode exchanges. Extracts transform payloads and decodes attributes:
    - *Attribute 1 (Encryption):* Maps IDs to 3DES-CBC, AES-CBC, AES-256-GCM, etc.
    - *Attribute 2 (Hash):* Maps IDs to HMAC-MD5-96, HMAC-SHA1-96, HMAC-SHA256, etc.
    - *Attribute 4 (GroupDesc):* Maps IDs to DH Groups 1, 2, 5, 14, 19, 20, etc.
  - **IKEv2 Layer (`scapy.contrib.ikev2`):** Extracts `IKEv2_payload_Transform` records for Transform Types 1 (ENCR), 2 (PRF), 3 (INTEG), and 4 (D-H).
  - **ESP Layer (IP Protocol 50 & UDP 4500 NAT-T):** Decodes 32-bit SPIs, tracks bidirectional flows, and aggregates packet volume.
  - **Zero-Tolerance Enforcement:** If total IKE + ESP packets equal zero, returns the strict `NO_IPSEC_TRAFFIC` contract with an automated L3/L4 protocol distribution profile.

### 3.3 Cryptographic Posture Scoring Engine
The assessment engine evaluates observed transforms against **NIST SP 800-77 Rev. 1**:

$$\text{Score} = \max\left(0, 100 - \sum \Delta_{\text{penalties}}\right)$$

```
                               Penalty Deductions
 ┌──────────────────────┬────────────┬──────────────────────────────────────────┐
 │ Parameter            │ Deduction  │ Condition                                │
 ├──────────────────────┼────────────┼──────────────────────────────────────────┤
 │ IKE Protocol Version │ -40 points │ IKEv1 (RFC 2409)                         │
 │ IKE Exchange Mode    │ -15 points │ Aggressive Mode (Cleartext PSK Leak)     │
 │ Cipher Suite         │ -40 points │ 64-bit Block Ciphers (3DES, DES, Blowfish│
 │ Diffie-Hellman Group │ -30 points │ Groups 1, 2, 5 (<2048-bit MODP)          │
 │ Integrity Digest     │ -20 points │ MD5 or SHA-1 (RFC 6151 Broken Collision) │
 │ Forward Secrecy      │ -15 points │ Perfect Forward Secrecy (PFS) Disabled   │
 └──────────────────────┴────────────┴──────────────────────────────────────────┘
```

- **Compliance Grade:**
  - $\text{Score} \ge 85 \implies \mathbf{PASS\ (SECURE)}$
  - $\text{Score} < 85 \implies \mathbf{FAIL\ (CRITICAL)}$

### 3.4 Heuristic Encrypted Traffic Classifier
Classifies encrypted ESP traffic without breaking encryption by analyzing metadata statistics:

```
                  ┌───────────────────────────────────────────────┐
                  │           TRAFFIC CLASSIFICATION MODEL        │
                  └───────────────────────────────────────────────┘
                                          │
                  ┌───────────────────────┴───────────────────────┐
                  ▼                                               ▼
       Average Packet Size (B)                     Inter-Arrival Time (IAT)
                  │                                               │
      ┌───────────┼───────────┐                       ┌───────────┴───────────┐
      ▼           ▼           ▼                       ▼                       ▼
   < 260 B    650–1150 B   ≥ 1200 B                 ≤ 30 ms                 > 100 ms
 (VoIP Audio)  (Video)    (Bulk Data)             (Isochronous)           (Interactive)
      │           │           │                       │                       │
      └─────┬─────┴─────┬─────┘                       └───────────┬───────────┘
            │           │                                         │
            ▼           ▼                                         ▼
      ┌───────────┐┌───────────┐                            ┌───────────┐
      │   VoIP    ││ STREAMING │                            │ BULK DATA │
      │(Conf. 94%)││(Conf. 89%)│                            │(Conf. 92%)│
      └───────────┘└───────────┘                            └───────────┘
```

### 3.5 AI Remediation & Airgap Fallback Engine
- **Online Mode:** Asynchronously submits the cryptographic posture, score, and active threat list to **Groq Llama-3.3-70B-Versatile**. Instructs the model to act as an NTRO Senior Cryptographic Security Engineer and output:
  1. *Root Cause Summary*
  2. *Required Remediation Actions*
  3. *Hardened `/etc/ipsec.conf` Configuration Patch*
- **Air-Gapped Deterministic Fallback:** If `GROQ_API_KEY` is not configured or network calls fail, the engine triggers [`_build_fallback_playbook()`](file:///c:/Projects_Portfolio/Rakshak%20SIH2026160/backend/services/ai_engine.py#L11-L47). This immediately generates an NTRO High-Assurance Gateway Hardening configuration block incorporating IKEv2, AES-256-GCM, and DH Group 19/20.

### 3.6 Frontend Presentation Layer (React 19 / Vite / Tailwind)
- **Universal Shell ([`Shell.tsx`](file:///c:/Projects_Portfolio/Rakshak%20SIH2026160/frontend/src/components/Shell.tsx)):** Single top navigation bar containing interface dropdown, stream indicator, duration timer, and drawer navigation.
- **Cinematic Briefing ([`CinematicSplash.tsx`](file:///c:/Projects_Portfolio/Rakshak%20SIH2026160/frontend/src/components/CinematicSplash.tsx)):** Mission startup briefing with state checks and smooth transition.
- **Live SOC Dashboard ([`Phase1Dashboard.tsx`](file:///c:/Projects_Portfolio/Rakshak%20SIH2026160/frontend/src/components/dashboard/Phase1Dashboard.tsx)):** Real-time monitoring with `NetworkActivityGraph` (Recharts), `PostureScoreCard`, and `ActiveSATable`.
- **Forensic Report Dossier ([`ForensicReportView.tsx`](file:///c:/Projects_Portfolio/Rakshak%20SIH2026160/frontend/src/components/ForensicReportView.tsx)):** Comprehensive audit view rendering CVE details, active flows, remediation terminal, and one-click printable vector PDF export via `html2canvas` + `jspdf`.

---

## 4. DETAILED DATA PIPELINES & SEQUENCE FLOWS

### 4.1 Offline PCAP Dissection Pipeline
```mermaid
sequenceDiagram
    autonumber
    actor Analyst as SOC Analyst
    participant UI as LandingWorkspace (React)
    participant API as /api/analyze-pcap (FastAPI)
    participant Engine as pcap_parser (Scapy)
    participant AI as /api/generate-remediation
    participant Groq as Groq Llama-3.3-70B

    Analyst->>UI: Selects & uploads .pcap file
    UI->>API: POST /api/analyze-pcap (multipart file)
    Note over API: Securely writes file to tempdir with UUID
    API->>Engine: analyze_pcap(filepath)
    Engine->>Engine: Dissect ISAKMP / IKEv2 / ESP / L3-L4
    alt Zero IPsec Traffic Found
        Engine-->>API: Status: NO_IPSEC_TRAFFIC + Protocol Profile
        API-->>UI: Display Non-IPsec Traffic Profile
    else Active IPsec Found
        Engine->>Engine: Calculate NIST SP 800-77r1 Score
        Engine->>Engine: Classify Flows (VoIP, Video, Bulk, HTTPS)
        Engine-->>API: Full Telemetry Package
        API-->>UI: Render Forensic Dossier View
        UI->>AI: POST /api/generate-remediation
        alt Cloud Online
            AI->>Groq: Request Remediation Playbook
            Groq-->>AI: Playbook Text & Hardened Config
        else Airgapped / Offline
            AI->>AI: Generate Deterministic NIST SP 800-77r1 Fallback
        end
        AI-->>UI: Render Remediation Playbook in Terminal
    end
    Note over API: Delete temporary file in finally block
```

### 4.2 Live Real-Time Telemetry Pipeline
```mermaid
sequenceDiagram
    autonumber
    actor Analyst as SOC Analyst
    participant Shell as Topbar Controls
    participant API as /api/capture/start
    participant Sniffer as LiveCaptureEngine (Daemon)
    participant WS as /ws/telemetry (WebSocket)
    participant UI as Phase1Dashboard (React)

    Analyst->>Shell: Selects Interface (Ethernet / Wi-Fi)
    Analyst->>Shell: Clicks "START LIVE ENGINE"
    Shell->>API: POST /api/capture/start { interface }
    API->>Sniffer: start(interface)
    Note over Sniffer: Spawn ScapySnifferDaemon\nSpawn TelemetryTickerDaemon
    UI->>WS: Open WebSocket Connection
    loop Every 500ms
        Sniffer->>Sniffer: Aggregate delta packets, flows, threats
        Sniffer->>WS: Broadcast Telemetry JSON
        WS-->>UI: Update PPS Graph, SAs, Threat Feed
    end
    Analyst->>Shell: Clicks "HALT ENGINE"
    Shell->>API: POST /api/capture/stop
    API->>Sniffer: stop()
    Note over Sniffer: Signal stop_event & join threads
```

---

## 5. CONCURRENCY & MEMORY SAFETY

1. **Re-Entrant Locking (`threading.RLock`):** The `LiveCaptureEngine` protects all internal counters (`self.packets`, `self.ipsec_flows`, `self.threats`, `self.timeseries`) with an `RLock`. This ensures the 1-second ticker thread, packet callback thread, and WebSocket polling thread never read partially updated state.
2. **Rate-Limited WebSocket Throttling:** Rather than streaming raw packet events to the browser (which can crash the DOM at 10,000 pps), the backend aggregates metrics and emits a single consolidated telemetry frame every 500ms.
3. **Bounded Time-Series Buffers:** The live time-series PPS buffer is strictly capped at 30 samples (`self.timeseries.pop(0)`), preventing unbounded memory growth during long-running capture sessions.
4. **Guaranteed File Cleanup:** Ingested PCAP files written to disk are cleaned up via a guaranteed `finally` block:
   ```python
   finally:
       if os.path.exists(temp_file_path):
           os.remove(temp_file_path)
   ```

---

## 6. API SPECIFICATION & DATA CONTRACTS

| Endpoint | Method | Input | Response |
|:---|:---|:---|:---|
| `/api/health` | `GET` | None | `{ status, isCapturing, interface, totalPackets }` |
| `/api/interfaces` | `GET` | None | `{ status, current, interfaces: [...] }` |
| `/api/live/set-interface` | `POST` | `{ interface: string }` | `{ status, message, interface, isCapturing }` |
| `/api/capture/start` | `POST` | `{ interface?: string }` | `{ status, message, interface, isCapturing: true }` |
| `/api/capture/stop` | `POST` | None | `{ status, message, isCapturing: false, totalPackets }` |
| `/api/capture/reset` | `POST` | None | `{ status, message, isCapturing: false, telemetry }` |
| `/api/capture/telemetry` | `GET` | None | Real-time session telemetry object |
| `/ws/telemetry` | `WebSocket` | Upgrade | 500ms continuous stream of telemetry |
| `/api/analyze-pcap` | `POST` | Multipart file upload | Cryptographic dissection payload or `NO_IPSEC_TRAFFIC` |
| `/api/generate-remediation` | `POST` | `{ score, status, threats, posture }` | `{ remediation_playbook: string }` |
