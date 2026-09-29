# PROJECT RAKSHAK (रक्षक) — SOVEREIGN VISION
### *Suraksha • Vigyan • Nidhana* (Security • Science • Forensic Diagnosis)
**National Technical Research Organisation (NTRO) • Problem Statement SIH-26160**

---

## 1. EXECUTIVE VISION & STRATEGIC IMPERATIVE

In modern military command-and-control, intelligence gathering, and critical national infrastructure (CNI) networks, confidential communications traverse untrusted public and shared carrier infrastructure. To establish secure enclaves, national security agencies rely on **IPsec (Internet Protocol Security)** VPN tunnels adhering to ESP (Encapsulating Security Payload) and IKE (Internet Key Exchange) architectures.

However, legacy infrastructure frequently operates in a state of **cryptographic decay**:
- **Obsolete Ciphers in Active Duty:** Decades-old 64-bit block ciphers such as Triple-DES (3DES), DES, and Blowfish remain enabled for backward compatibility, leaving gateways vulnerable to birthday-collision plaintext recovery attacks (**SWEET32 - CVE-2016-2183**).
- **Substandard Prime Moduli:** Continued use of Diffie-Hellman Groups 1, 2, and 5 (768-bit and 1024-bit primes) exposes communications to precomputed discrete-logarithm cryptanalysis by well-funded adversaries (**Logjam - CVE-2015-4000**).
- **Cleartext Credential Leakage:** Legacy IKEv1 Aggressive Mode handshakes transmit pre-shared key (PSK) hashes in the clear, enabling offline dictionary and brute-force attacks by passive eavesdroppers.
- **Broken Collision Resistance:** Deprecated hashing functions such as HMAC-MD5 and HMAC-SHA-1 violate integrity guarantees and enable potential Message Authentication Code forgery.

### The Operational Dilemma: Active Auditing vs. Mission Integrity
Conventional cybersecurity compliance methodologies mandate either:
1. Direct extraction and auditing of gateway configuration files and private keys.
2. Active vulnerability scanning or in-line decryption appliances.

In sovereign defense networks, **active probing is unacceptable**:
- It introduces network latency and packet jitter into mission-critical streams.
- It alerts adversaries to ongoing surveillance through network telemetry noise.
- It introduces single-point-of-failure decryption proxies that themselves become high-value targets.
- It risks exposing sovereign private cryptographic keys during audit operations.

---

## 2. THE RAKSHAK PHILOSOPHY: NON-INTRUSIVE PASSIVE INTELLIGENCE

**Project RAKSHAK (रक्षक)** was engineered to solve NTRO Problem Statement 26160 by delivering a **zero-knowledge, non-intrusive, passive cryptographic audit and forensic surveillance platform**. 

Operating purely by tapping network links (optical TAP, SPAN/mirror port) or ingesting forensic packet capture traces (`.pcap`/`.pcapng`), RAKSHAK embodies four foundational doctrines:

```
┌─────────────────────────────────────────────────────────────────────────┐
│                    THE FOUR FOUNDATIONAL DOCTRINES                      │
├────────────────────┬────────────────────┬───────────────────────────────┤
│ 1. ZERO PAYLOAD    │ 2. ZERO SYNTHETIC  │ 3. AIR-GAPPED HIGH ASSURANCE  │
│    DECRYPTION      │    DATA TOLERANCE  │    100% offline self-reliance │
│    Metadata-only   │    No hallucinated │    Deterministic backup       │
│    inspection      │    compliance scores│    for cloud AI outages       │
├────────────────────┴────────────────────┴───────────────────────────────┤
│ 4. AUTONOMOUS REMEDIATION                                               │
│    Translating forensic diagnosis into deployable configuration patches │
└─────────────────────────────────────────────────────────────────────────┘
```

### Doctrine 1: Zero Payload Decryption & Zero Key Exposure
RAKSHAK **never attempts to decrypt the encrypted ESP payload**. It derives its entire cryptographic intelligence from:
- Cleartext Phase 1 / Phase 2 Security Association (SA) transform proposals negotiated across UDP ports 500 and 4500 (ISAKMP / IKEv1 / IKEv2).
- ESP (IP Protocol 50) and NAT-Traversal encapsulation header metadata (Security Parameters Index - SPI, sequence numbers, and packet lengths).
- Traffic pattern metrics including inter-arrival times (IAT), burst ratios, and size distributions.

This ensures **zero risk of key compromise** and preserves absolute compliance with operational security (OPSEC) protocols.

### Doctrine 2: Zero Synthetic Data Tolerance
A security assessment tool that invents default scores or displays synthetic metrics in the absence of valid data poses a critical intelligence risk. RAKSHAK enforces strict data integrity:
- If a capture file contains zero IPsec traffic, the engine returns `NO_IPSEC_TRAFFIC` rather than an estimated score.
- The system presents a non-IPsec packet profile (Layer 3/4 protocol distribution, encrypted vs. plaintext ratios) to guide the analyst, ensuring complete operational honesty.

### Doctrine 3: Air-Gapped High Assurance
Military Cyber Operations Centers (Mil-SOCs) and intelligence facilities operate in completely isolated, air-gapped enclaves with no external internet egress. RAKSHAK is fully autonomous:
- All core packet dissection, compliance scoring, flow reconstruction, and visualization execute offline.
- When cloud-accelerated generative AI is unavailable, a deterministic high-assurance rules engine instantly synthesizes compliant configuration patches based on NIST SP 800-77 Rev. 1 mandates.

### Doctrine 4: Autonomous Closed-Loop Remediation
Diagnosing a vulnerability without providing an immediate, actionable remedy creates operational friction. RAKSHAK closes the loop between forensic detection and defense:
- It isolates every detected CVE or standards violation.
- It generates hardened gateway configuration patches (for strongSwan, Libreswan, Cisco IOS/ASA) ready for immediate deployment by network administrators.

---

## 3. REAL-WORLD OPERATIONAL SCENARIOS

### Scenario A: Border Outpost & Cross-Border Link Surveillance
- **Context:** Forward-deployed tactical command nodes communicating over shared commercial satellite (SATCOM) or microwave links.
- **Threat:** Opposing SIGINT units capturing raw encrypted traffic for offline storage and eventual cryptanalysis.
- **RAKSHAK Role:** Taps the gateway interface passively. Immediately alerts commanders if legacy IKEv1 Aggressive Mode or 3DES ciphers are negotiated, preventing adversary data harvesting.

### Scenario B: Critical National Infrastructure (CNI) Health Audit
- **Context:** Power grid substations, oil & gas SCADA telemetry, and railway signaling networks communicating across private IPsec tunnels.
- **Threat:** Unpatched industrial routers running obsolete firmware with Diffie-Hellman Group 2 (1024-bit MODP) keys.
- **RAKSHAK Role:** Operators upload routine maintenance PCAP dumps. RAKSHAK audits tunnel health against NIST SP 800-77 Rev. 1 without taking critical industrial control systems offline.

### Scenario C: Incident Response & Insider Threat Investigation
- **Context:** A SOC detects suspicious data egress through an authorized IPsec tunnel.
- **Threat:** Malicious data exfiltration masked inside standard encrypted VPN tunnels.
- **RAKSHAK Role:** Evaluates packet size distribution and burst ratios. Without breaking encryption, identifies that the flow conforms to bulk file transfer rather than regular interactive traffic, isolating the rogue SPI.

---

## 4. FUTURE STRATEGIC ROADMAP

1. **Post-Quantum Cryptography (PQC) Transition Engine:**
   - Incorporation of NIST PQC standards (FIPS 203 ML-KEM, FIPS 204 ML-DSA) into the compliance matrix.
   - Passive detection of hybrid classical/quantum-safe IKEv2 exchanges (RFC 9370).
2. **Extended eBPF Kernel Acceleration:**
   - In-kernel eBPF packet ring buffers for passive monitoring at wire speeds up to 100 Gbps.
3. **Autonomous Active Probing Quarantine (Air-Gapped SOAR):**
   - Direct integration with sovereign Security Orchestration, Automation, and Response (SOAR) frameworks to push dynamic firewall ACLs upon threat identification.
