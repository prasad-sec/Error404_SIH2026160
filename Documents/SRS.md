# SOFTWARE REQUIREMENTS SPECIFICATION (SRS)
## PROJECT RAKSHAK (रक्षक)
### Passive IPsec Cryptographic Intelligence & Forensic Analysis Platform
**National Technical Research Organisation (NTRO) • Problem Statement SIH-26160**

---

## 1. INTRODUCTION

### 1.1 Purpose
This Software Requirements Specification (SRS) document details the complete functional, non-functional, interface, and compliance requirements for **Project RAKSHAK**. It establishes the formal technical benchmark for the system's development, testing, cryptographic validation, and operational deployment.

### 1.2 Document Conventions
- **MUST / SHALL:** Mandatory requirement. Failure to implement renders the system non-compliant.
- **SHOULD / RECOMMENDED:** Desirable feature or recommended operational practice.
- **MAY / OPTIONAL:** Permissible design choice subject to operational constraints.

### 1.3 Intended Audience
- Military SOC Analysts & Defensive Cyber Operations Teams
- NTRO Forensic Auditors & Cryptographic Evaluators
- Software Engineers & Security Researchers
- CERT-In National Cyber Defense Incident Handlers

### 1.4 Project Scope
Project RAKSHAK is a specialized, zero-knowledge, passive network security inspection and forensic analysis platform. The software inspects IPsec handshakes and Encapsulating Security Payload (ESP) streams, evaluates cryptographic strength against NIST guidelines without decrypting underlying user data, infers traffic patterns via heuristic metadata, and synthesizes remediation configuration playbooks.

### 1.5 References
- **NIST SP 800-77 Rev. 1:** *Guide to IPsec VPNs* (National Institute of Standards and Technology)
- **RFC 2409:** *The Internet Key Exchange (IKEv1)*
- **RFC 7296:** *Internet Key Exchange Protocol Version 2 (IKEv2)*
- **RFC 4301:** *Security Architecture for the Internet Protocol*
- **RFC 4303:** *IP Encapsulating Security Payload (ESP)*
- **RFC 8221:** *Cryptographic Algorithm Implementation Requirements and Usage Guidance for ESP and AH*
- **RFC 8247:** *Algorithm Implementation Requirements and Usage Guidance for IKEv2*
- **RFC 6151:** *Updated Security Considerations for the MD5 and HMAC-MD5 Algorithms*

---

## 2. OVERALL DESCRIPTION

### 2.1 Product Perspective
RAKSHAK functions as an autonomous, self-contained cyber intelligence sensor. It operates either attached to a passive Network TAP / SPAN port for live wire surveillance, or as an offline ingestion terminal analyzing packet capture files (`.pcap`, `.pcapng`). It does not inject, modify, forward, or terminate network traffic.

```
┌────────────────────────────────────────────────────────────────────────┐
│                        OPERATIONAL CONTEXT                             │
│                                                                        │
│   [Protected Gateway A] ========= IPsec Tunnel ========= [Gateway B]  │
│                                      │                                 │
│                             Optical TAP / SPAN                         │
│                                      ▼                                 │
│                        ┌───────────────────────────┐                   │
│                        │   PROJECT RAKSHAK CORE    │                   │
│                        │ (Passive Sensor Platform) │                   │
│                        └─────────────┬─────────────┘                   │
│                                      ▼                                 │
│                        ┌───────────────────────────┐                   │
│                        │  Air-Gapped SOC Terminal  │                   │
│                        │ (NIST Audit & Remediation)│                   │
│                        └───────────────────────────┘                   │
└────────────────────────────────────────────────────────────────────────┘
```

### 2.2 User Classes & Characteristics
1. **Tier-1 SOC Operator:** Monitors real-time packets per second (PPS), tunnel volume, and live threat alert feeds.
2. **Tier-2 Cryptographic Forensics Analyst:** Conducts deep offline `.pcap` dissection, reviews IKE transform proposals, evaluates Diffie-Hellman bit strengths, and verifies compliance against NIST SP 800-77 Rev. 1.
3. **Cyber Defense Administrator:** Exports actionable remediation playbooks and configuration patches (`ipsec.conf`) for gateway deployment.

### 2.3 Operating Environment
- **Host Architectures:** x86_64, ARM64.
- **Operating Systems:** Windows 10/11 Enterprise, Ubuntu Linux 22.04 LTS+, RHEL 9+.
- **Packet Capture Drivers:** Npcap (WinPcap-compatible mode) on Windows; libpcap 1.10+ on Linux.
- **Runtimes:** Python 3.12+, Node.js 18.0+.

### 2.4 Design & Implementation Constraints
- **Zero Decryption Constraint:** The system must never require or accept private keys or attempt payload decryption.
- **Air-Gap Constraint:** The entire system must function without internet access. Cloud AI capabilities must fail gracefully to deterministic offline rule bases.
- **Ephemeral Storage Constraint:** Uploaded capture files must be scrubbed from temporary disk caches immediately upon dissection.

---

## 3. SPECIFIC REQUIREMENTS

### 3.1 Functional Requirements (FR)

#### FR-01: Offline Forensic PCAP Ingestion
- **Description:** The system shall accept upload of forensic packet captures in `.pcap`, `.pcapng`, and `.cap` formats up to 500 MB in size.
- **Inputs:** Multipart form data file stream.
- **Processing:** Validates file extension, writes securely to an isolated temporary UUID-named path, and passes the path to the Scapy dissection engine.
- **Outputs:** Comprehensive forensic telemetry object.
- **Error Condition:** Rejects non-PCAP file formats with HTTP 400 and an explicit validation error message.

#### FR-02: Strict Zero-Tolerance IPsec Purge Contract
- **Description:** If an ingested packet capture contains zero IKE and zero ESP packets, the system shall strictly return status `NO_IPSEC_TRAFFIC`.
- **Constraint:** The system must NEVER invent fallback compliance scores, default grades, or fake security associations.
- **Outputs:** JSON object with `score: null`, `grade: "N/A"`, `posture: null`, and an empty threat list.

#### FR-03: Non-IPsec Traffic Profiler
- **Description:** When zero IPsec traffic is detected in an uploaded trace, the engine shall compute a high-level Layer 3 / Layer 4 profile.
- **Outputs:** Total packets, encrypted-to-plaintext traffic ratio (based on destination ports such as 443, 853, 22 vs. 80, 21, 23, 53), and counts of dominant protocols (TCP, UDP, ICMP, ARP, IPv6).

#### FR-04: IKEv1 / IKEv2 Security Association Dissection
- **Description:** The engine shall parse UDP ports 500 and 4500 (ISAKMP and IKEv2).
- **Processing:** Decodes Transform Payloads across all negotiated proposals:
  - Transform Type 1 (Encryption): Resolves cipher suite (e.g., 3DES-CBC, AES-256-GCM, AES-CBC).
  - Transform Type 2 (PRF): Resolves pseudo-random function.
  - Transform Type 3 (Integrity): Resolves hash/MAC algorithm (e.g., HMAC-MD5-96, HMAC-SHA384-192).
  - Transform Type 4 (Diffie-Hellman Group): Resolves prime or elliptic curve parameters (e.g., Group 2, Group 14, Group 19).

#### FR-05: Aggressive Mode PSK Hash Leak Detection
- **Description:** The engine shall inspect the ISAKMP header exchange type field.
- **Condition:** If `Exchange Type == 4` (`Aggressive Mode`), the system shall flag a `CRITICAL` threat event indicating unauthenticated Pre-Shared Key hash disclosure.

#### FR-06: ESP Flow Reconstruction & SPI Extraction
- **Description:** The engine shall detect IP Protocol 50 (ESP) packets and UDP 4500 NAT-Traversal ESP frames.
- **Processing:** Extracts the 32-bit Security Parameters Index (SPI), aggregates bidirectional byte and packet counters, tracks timestamps, and computes average packet size and inter-arrival time (IAT).

#### FR-07: NIST SP 800-77 Rev. 1 Posture Scoring
- **Description:** The system shall compute a deterministic security score on a 0–100 scale:
  $$\text{Score} = 100 - \Delta_{\text{IKE}} - \Delta_{\text{Cipher}} - \Delta_{\text{DH}} - \Delta_{\text{Integrity}} - \Delta_{\text{PFS}}$$
  - IKEv1 deduction: **-40 points**
  - Aggressive Mode deduction: **-15 points**
  - 64-bit cipher deduction (3DES, DES, Blowfish): **-40 points**
  - Substandard DH group deduction (<2048-bit prime): **-30 points**
  - Weak hash deduction (MD5, SHA-1): **-20 points**
  - Disabled PFS deduction: **-15 points**
- **Threshold:** $\ge 85 \rightarrow \text{PASS (SECURE)}$; $< 85 \rightarrow \text{FAIL (CRITICAL)}$.

#### FR-08: Live Physical Network Sniffing
- **Description:** The backend shall enumerate available physical network interfaces, filtering out loopback, disconnected adapters, and virtual/WSL adapters.
- **Processing:** Spawns a dedicated Scapy sniffing daemon thread (`scapy.sniff(store=False)`) bound to the chosen adapter, synchronized with thread-safe `RLock` primitives.

#### FR-09: Rate-Limited WebSocket Telemetry
- **Description:** The backend shall host `/ws/telemetry` streaming live statistics at 500ms intervals to prevent browser thread saturation.
- **Outputs:** Real-time packets, packets per second (PPS), active flows, threat alerts, and time-series history.

#### FR-10: Generative AI Remediation
- **Description:** When requested, the system shall call Groq Llama-3.3-70B-Versatile to convert parsed vulnerabilities into a structured remediation playbook (Root Cause Summary, Required Actions, and a hardened `/etc/ipsec.conf` patch).

#### FR-11: Deterministic Air-Gap Fallback
- **Description:** If `GROQ_API_KEY` is missing or external connectivity fails, the engine shall immediately generate a mathematically compliant, pre-compiled NIST SP 800-77 Rev. 1 remediation playbook without throwing an error.

#### FR-12: Printable Vector PDF Forensic Export
- **Description:** The frontend shall render a complete, printable forensic dossier including cryptographic scorecards, CVE breakdown cards, active flow tables, and remediation patches, exportable to vector PDF via `html2canvas` and `jspdf`.

---

### 3.2 External Interface Requirements

#### 3.2.1 User Interfaces
- **Universal Shell:** Responsive dark-mode SOC shell with collapsible navigation drawer, top-bar interface switcher, and duration timer.
- **Cinematic Briefing:** Splash screen initializing visual and audio state.
- **Live SOC Dashboard:** Real-time throughput graph, active SA table, and live threat feed.
- **Offline Ingestion Workspace:** Drag-and-drop file upload target with progress feedback.
- **Forensic Dossier View:** Complete forensic audit report with export to PDF.

#### 3.2.2 Communications Interfaces
- **HTTP REST API:** FastAPI endpoints accepting JSON payloads and multipart file uploads over port 8000.
- **WebSocket Stream:** Bidirectional WebSocket protocol at `ws://<host>:8000/ws/telemetry`.

---

### 3.3 Non-Functional Requirements (NFR)

#### NFR-01: Performance & Latency
- The backend shall parse a 100 MB PCAP file within **3.5 seconds** on standard quad-core hardware.
- The live sniffer shall process up to **15,000 packets per second** without packet drop or buffer overflow.
- WebSocket telemetry push interval shall not exceed **500 milliseconds**.

#### NFR-02: Safety & Ephemeral Disk Hygiene
- Uploaded PCAP files written to `/tmp` or system temporary directories must be securely deleted in a protected `finally` block immediately after dissection completes.

#### NFR-03: Security & Non-Intrusiveness
- The platform shall be completely passive. It must not inject packets, send ARP probes, or modify existing network connections.

#### NFR-04: Reliability & Air-Gap Self-Containment
- The system must function completely without internet access. All fonts, scripts, icons, and fallback templates must be bundled locally.

#### NFR-05: Usability & Military SOC Aesthetics
- The user interface must employ a high-contrast cyber dark theme (background `#000000`, accents in cyan, emerald, amber, and rose) with monospaced data presentation for optimal 24/7 visibility.

---

## 4. CRYPTOGRAPHIC STANDARDS COMPLIANCE MATRIX

| Component | Insecure / Prohibited | NIST SP 800-77 Rev. 1 Mandatory | Compliance RFCs |
|:---|:---|:---|:---|
| **IKE Protocol** | IKEv1 (RFC 2409), Aggressive Mode | **IKEv2 (RFC 7296)** with Cookie Anti-DoS | RFC 7296, RFC 8247 |
| **Cipher Suite** | 3DES-CBC, DES, Blowfish, CAST, RC5 | **AES-256-GCM**, AES-128-GCM, AES-256-CBC | RFC 4106, RFC 8221 |
| **Key Exchange (DH)** | Group 1 (768-bit), Group 2 (1024-bit), Group 5 (1536-bit) | **Group 19 (ECP-256)**, **Group 20 (ECP-384)**, **Group 14 (MODP-2048)** | RFC 5114, RFC 8247 |
| **Integrity & PRF** | HMAC-MD5-96, HMAC-SHA1-96 | **HMAC-SHA384-192**, HMAC-SHA256-128, AEAD ICV | RFC 4868, RFC 6151 |
| **Forward Secrecy** | PFS Disabled | **PFS Mandated** (Dedicated Phase 2 Key Exchange) | NIST SP 800-77r1 §4.3 |

---

## 5. THREAT & VULNERABILITY CLASSIFICATION MATRIX

| Vulnerability | CVE / RFC | Severity | Forensic Fingerprint | Attack Vector | Automated Remediation |
|:---|:---|:---|:---|:---|:---|
| **SWEET32** | CVE-2016-2183 | `CRITICAL` | Transform Type 1 == `3DES-CBC` or `Blowfish` | Birthday collision attack after $2^{32}$ blocks (~32 GB) allows plaintext recovery. | Mandate AES-256-GCM in `/etc/ipsec.conf`. |
| **Logjam** | CVE-2015-4000 | `CRITICAL` | Transform Type 4 == `Group 1`, `Group 2`, or `Group 5` | Precomputed discrete logarithm tables against 1024-bit primes allow passive decryption. | Migrate to DH Group 19 (ECP-256) or Group 20 (ECP-384). |
| **IKEv1 Aggressive Mode** | RFC 2409 §4.6 | `CRITICAL` | ISAKMP Exchange Type == `4` | Identity payloads and PSK hashes transmitted in cleartext, vulnerable to offline cracking. | Enforce IKEv2 or certificate-based authentication. |
| **Broken Digest Collision** | RFC 6151 | `HIGH` | Transform Type 3 == `HMAC-MD5-96` or `HMAC-SHA1-96` | Mathematical collisions allow potential MAC forgery and frame manipulation. | Replace with HMAC-SHA384-192 or AEAD. |
| **PFS Omission** | NIST SP 800-77 §4.3 | `HIGH` | Quick Mode omitting DH exchange | Compromise of gateway private key retroactively decrypts all past recorded sessions. | Configure `pfs=yes` with mandatory re-key intervals. |
