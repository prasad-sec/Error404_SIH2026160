"""
Project RAKSHAK - NTRO Cybersecurity AI Remediation Engine
Groq Llama-3.3-70B-Versatile Integration & Deterministic High-Assurance Fallback
"""

import json
from typing import Dict, List, Any, Optional
from core.config import logger, get_groq_client


def _build_fallback_playbook(score: int, posture: Dict[str, Any], threats: List[Any]) -> str:
    """Builds deterministic high-assurance NTRO remediation playbook when AI is offline."""
    ike_val = posture.get("ikeVersion", {}).get("value", "IKEv1") if posture else "IKEv1"
    enc_val = posture.get("encryption", {}).get("value", "3DES-CBC") if posture else "3DES-CBC"
    dh_val = posture.get("dhGroup", {}).get("value", "Group 2 (MODP 1024-bit)") if posture else "Group 2 (MODP 1024-bit)"
    integ_val = posture.get("integrity", {}).get("value", "HMAC-MD5-96") if posture else "HMAC-MD5-96"
    
    threat_titles = [t.get("title", "") for t in threats if isinstance(t, dict)]
    cve_ref = "CVE-2016-2183 (SWEET32) and CVE-2015-4000 (Logjam)" if not threat_titles else ", ".join(threat_titles[:2])

    return f"""1. ROOT CAUSE SUMMARY
The passive IPsec cryptographic inspection identified critical weaknesses including deprecated {ike_val} negotiation, vulnerable {enc_val} block cipher exposure ({cve_ref}), and substandard {dh_val} parameters. These obsolete cryptographic primitives permit discrete-log precomputation and birthday collision plaintext recovery without requiring gateway credential compromise.

2. REQUIRED ACTIONS
• Immediately mandate IKEv2 (RFC 7296) and permanently disable legacy IKEv1 across all gateway security associations.
• Transition from 64-bit block ciphers ({enc_val}) to Authenticated Encryption with Associated Data (AEAD) utilizing AES-256-GCM.
• Upgrade Diffie-Hellman groups to NIST SP 800-77 Rev. 1 compliant Group 19 (ECP-256) or Group 20 (ECP-384).
• Replace deprecated {integ_val} with HMAC-SHA384-192 or native AEAD GCM integrity verification.
• Enforce Perfect Forward Secrecy (PFS) with mandatory 28,800-second Security Association re-keying intervals.

3. CONFIGURATION PATCH
# /etc/ipsec.conf - NTRO High-Assurance Gateway Hardening Profile
# Remediates SWEET32 ({enc_val}) & Logjam ({dh_val})
conn ntro-hardened-ipsec
    keyexchange=ikev2
    ike=aes256gcm16-prfsha384-ecp384,aes256-sha384-modp3072!
    esp=aes256gcm16-ecp384,aes256-sha384!
    dpdaction=restart
    dpddelay=30s
    dpdtimeout=120s
    auto=start
    type=tunnel
    left=%defaultroute
    leftauth=pubkey
    right=%any
    rightauth=pubkey"""


async def generate_remediation_playbook(
    score: Optional[int], 
    posture: Optional[Dict[str, Any]], 
    threats: List[Any], 
    filename: str = "unknown.pcap"
) -> str:
    """
    Calls Groq Llama-3.3-70B-Versatile to analyze posture weaknesses and generate an actionable playbook.
    Fails gracefully to deterministic high-assurance playbook if GROQ_API_KEY is missing or errors out.
    """
    if score is None or posture is None:
        return "NO_IPSEC_TRAFFIC: No active IPsec SAs established in trace. AI Remediation playbook generation omitted."

    safe_score = score
    safe_posture = posture or {}
    safe_threats = threats or []

    groq_client = get_groq_client()
    if not groq_client:
        logger.info("GROQ_API_KEY unset or placeholder. Serving deterministic high-assurance NTRO remediation playbook.")
        return _build_fallback_playbook(safe_score, safe_posture, safe_threats)

    system_prompt = (
        "You are an elite NTRO Cybersecurity AI specialist in passive IPsec cryptanalysis, "
        "nation-state adversary defenses, and NIST SP 800-77 Rev. 1 compliance."
    )

    ike_ver = safe_posture.get("ikeVersion", {}).get("value", "Unknown")
    cipher = safe_posture.get("encryption", {}).get("value", "Unknown")
    dh_group = safe_posture.get("dhGroup", {}).get("value", "Unknown")
    integrity = safe_posture.get("integrity", {}).get("value", "Unknown")
    pfs = safe_posture.get("pfs", {}).get("value", "Unknown")

    user_prompt = (
        f"Analyze this captured IPsec trace:\n"
        f" - File: {filename}\n"
        f" - IKE Version: {ike_ver}\n"
        f" - Cipher: {cipher}\n"
        f" - DH Group: {dh_group}\n"
        f" - Integrity: {integrity}\n"
        f" - PFS Status: {pfs}\n"
        f" - Detected Threats: {json.dumps(safe_threats)}\n"
        f" - Calculated Score: {safe_score}/100\n\n"
        f"Provide a professional NTRO forensic assessment:\n"
        f"1. ROOT CAUSE: 2 sentences explaining why this configuration passed or failed NIST SP 800-77r1.\n"
        f"2. TACTICAL REMEDIATION: Bulleted action items.\n"
        f"3. CONFIGURATION PATCH: Exact strongSwan (ipsec.conf / swanctl.conf) block fixing detected flaws."
    )

    try:
        completion = await groq_client.chat.completions.create(
            model="llama-3.3-70b-versatile",
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt}
            ],
            temperature=0.2,
            max_tokens=1024
        )

        playbook_text = completion.choices[0].message.content.strip()
        logger.info("Successfully generated AI remediation playbook via Groq llama-3.3-70b-versatile.")
        return playbook_text

    except Exception as e:
        logger.warning(f"Groq API call failed ({str(e)}). Falling back to autonomous NTRO playbook.")
        return _build_fallback_playbook(safe_score, safe_posture, safe_threats)
