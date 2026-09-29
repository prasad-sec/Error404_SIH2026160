"""
Project RAKSHAK - Pydantic Request & Response Data Models
"""

from pydantic import BaseModel
from typing import Optional, List, Dict, Any


class CaptureStartRequest(BaseModel):
    interface: Optional[str] = None


class SetInterfaceRequest(BaseModel):
    interface: str


class RemediationRequest(BaseModel):
    filename: str = "unknown.pcap"
    score: Optional[int] = None
    status: Optional[str] = None
    threats: List[Any] = []
    posture: Optional[Dict[str, Any]] = None


class RemediationResponse(BaseModel):
    remediation_playbook: str
