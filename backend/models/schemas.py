"""
Project RAKSHAK - Pydantic Request & Response Data Models
"""

from pydantic import BaseModel
from typing import Optional, List, Dict, Any


class CaptureStartRequest(BaseModel):
    interface: Optional[str] = "Wi-Fi"


class RemediationRequest(BaseModel):
    filename: str = "unknown.pcap"
    score: Optional[int] = None
    status: Optional[str] = None
    threats: List[Any] = []
    posture: Optional[Dict[str, Any]] = None


class RemediationResponse(BaseModel):
    remediation_playbook: str
