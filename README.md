# PROJECT RAKSHAK (रक्षक)
### *SURAKSHA • VIGYAN • NIDHANA* (Protection • Intelligence • Precision)
**Sovereign Cryptographic Intelligence & Passive IPsec Forensic Engine**  
*Developed by **Team Error 404** • Smart India Hackathon (SIH) 2026*  
*National Technical Research Organisation (NTRO) • Problem Statement ID: 2026160*

---

## 📌 OVERVIEW

**Project RAKSHAK (रक्षक)** is an indigenous, non-intrusive, zero-knowledge passive network security intelligence and cryptographic forensic platform engineered by **Team Error 404** for **NTRO Problem Statement 2026160**.

RAKSHAK audits active and recorded IPsec VPN tunnels across critical defense networks and enterprise infrastructure. Operating strictly via passive network TAPs, mirror ports (SPAN), or offline `.pcap`/`.pcapng` forensic traces, RAKSHAK evaluates cryptographic posture against **NIST SP 800-77 Rev. 1** standards without decrypting user payloads, requiring private keys, or disrupting mission-critical traffic.

---

## 👥 TEAM & HACKATHON ATTRIBUTION

- **Team Name:** Team Error 404
- **Organization / Ministry:** National Technical Research Organisation (NTRO)
- **Problem Statement ID:** 2026160
- **Tagline:** *SURAKSHA • VIGYAN • NIDHANA* (Sovereign Cryptographic Intelligence & IPsec Forensics)

---

## 📚 DETAILED DOCUMENTATION

For in-depth specifications, operational concepts, and system designs, consult the dedicated documentation files:

| Document | Description | Link |
|:---|:---|:---|
| **Sovereign Vision** | Executive rationale, strategic doctrines, operational scenarios, and PQC roadmap | [📖 Read VISION.md](./Documents/VISION.md) |
| **Software Requirements Specification** | Formal SRS with functional & non-functional requirements and compliance matrices | [📋 Read SRS.md](./Documents/SRS.md) |
| **System Architecture** | Subsystem blueprints, sequence diagrams, scoring formulas, and data pipelines | [🏛️ Read ARCHITECTURE.md](./Documents/ARCHITECTURE.md) |

---

## ✨ KEY FEATURES

- 🛡️ **Zero-Knowledge Passive Dissection:** Analyzes IKEv1/IKEv2 handshakes and ESP header metadata without touching private keys or decrypting payloads.
- 📐 **NIST SP 800-77 Rev. 1 Compliance:** Mathematically scores cryptographic postures from 0 to 100 with zero synthetic fallback tolerance.
- 🚨 **Automated Vulnerability Detection:** Isolates critical vulnerabilities including **SWEET32** (CVE-2016-2183), **Logjam** (CVE-2015-4000), IKEv1 Aggressive Mode PSK leaks, and deprecated hashing digests (MD5/SHA-1).
- 📊 **Heuristic Traffic Classifier:** Statistically classifies encrypted flows into VoIP, High-Definition Video, Bulk Exfiltration, or HTTPS based on packet size distributions and inter-arrival times.
- ⚡ **Live Network Sniffer:** Captures live traffic across active physical adapters (Ethernet / Wi-Fi) with intelligent virtual/WSL bypass and 500ms rate-limited WebSocket telemetry.
- 🤖 **Hybrid AI Remediation:** Generates custom gateway hardening patches (`ipsec.conf`) using **Groq Llama-3.3-70B-Versatile** with instant deterministic fallback for air-gapped deployments.
- 📄 **Vector PDF Dossier Export:** Generates printable, high-resolution forensic audit reports directly from the browser on demand.

---

## 🛠️ TECHNOLOGY STACK

- **Backend:** Python 3.12, FastAPI, Scapy 2.6, Uvicorn, Psutil, Groq SDK, Python-Dotenv
- **Frontend:** React 19, TypeScript, Vite 8, Tailwind CSS, Recharts, Framer Motion, Lucide Icons, html2canvas, jsPDF
- **Networking Protocols:** IPsec ESP (Protocol 50), ISAKMP/IKEv1 (UDP 500), IKEv2 (RFC 7296), NAT-Traversal (UDP 4500)
- **Compliance Baseline:** NIST SP 800-77 Rev. 1, RFC 4301, RFC 4303, RFC 8221, RFC 8247

---

## 🚀 QUICK START GUIDE

### 1. Prerequisites
- **Python:** Version 3.12+ installed
- **Node.js:** Version 18.0+ or 20.0+ LTS installed
- **Packet Capture Driver:**
  - **Windows:** Npcap (ensure *"Install Npcap in WinPcap API-compatible Mode"* is checked)
  - **Linux:** `sudo apt-get install libpcap-dev`

---

### 2. Start the Backend Server

```powershell
# Navigate to backend directory
cd backend

# Install dependencies
pip install -r requirements.txt

# (Optional) Add your Groq API key to .env for live AI generation
# GROQ_API_KEY=gsk_your_key_here

# Launch FastAPI with Uvicorn
python -m uvicorn main:app --host 0.0.0.0 --port 8000 --reload
```
- **Backend API:** http://localhost:8000
- **Live Telemetry Stream:** ws://localhost:8000/ws/telemetry

---

### 3. Start the Frontend Server

```powershell
# Open a new terminal and navigate to frontend directory
cd frontend

# Install dependencies
npm install

# Launch Vite development server
npm run dev
```
- **SOC Web Dashboard:** http://localhost:5173

---

## 🧪 OPERATIONAL WORKFLOWS

### A. Real-Time Hardware Sniffing
1. Open the SOC Web Dashboard in your browser (`http://localhost:5173`).
2. After the cinematic splash screen, ensure your active network adapter is selected in the top bar.
3. Click **"START LIVE CAPTURE"** to begin real-time packet monitoring and telemetry streaming.

### B. Offline Forensic PCAP Ingestion
1. Open the collapsible sidebar drawer and select **"Offline PCAP Ingestion"**.
2. Drag and drop any `.pcap` or `.pcapng` capture file.
3. Click **"ANALYZE PCAP TRACE"** to evaluate cryptographic posture.
4. Click **"GENERATE AUDIT REPORT"** to inspect the detailed dossier and export the findings as a printable PDF.

---

## 🇮🇳 NATIONAL SECURITY & HACKATHON ATTRIBUTION

Engineered by **Team Error 404** for **Smart India Hackathon (SIH) 2026** under **Problem Statement 2026160** (*National Technical Research Organisation - NTRO*).

Designed to safeguard India's critical communication corridors, defense enclaves, and sovereign cyberspace.

**Jai Hind.** 🇮🇳
