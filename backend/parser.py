"""
Project RAKSHAK - Backward Compatibility Bridge for parser.py
Redirects to modular services/pcap_parser.py
"""

from services.pcap_parser import (
    analyze_pcap,
    _build_no_ipsec_response,
    _normalize_encr,
    _normalize_hash,
    _normalize_dh
)

__all__ = [
    "analyze_pcap",
    "_build_no_ipsec_response",
    "_normalize_encr",
    "_normalize_hash",
    "_normalize_dh"
]
