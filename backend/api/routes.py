"""
Project RAKSHAK - FastAPI Modular API Router
Routes for PCAP Ingestion, Live Telemetry Control, and AI Remediation
"""

from fastapi import APIRouter, UploadFile, File, HTTPException
import os
import shutil
import tempfile
import uuid
from typing import Optional

from core.config import logger
from models.schemas import CaptureStartRequest, SetInterfaceRequest, RemediationRequest, RemediationResponse
from services.pcap_parser import analyze_pcap
from services.live_sniffer import capture_engine, get_available_interfaces
from services.ai_engine import generate_remediation_playbook

router = APIRouter(prefix="/api", tags=["RAKSHAK Forensics"])


@router.get("/health")
async def health_check():
    """Returns backend system status and capture state."""
    return {
        "status": "healthy",
        "isCapturing": capture_engine.is_capturing,
        "interface": capture_engine.interface,
        "totalPackets": capture_engine.packets
    }


@router.get("/interfaces")
async def list_interfaces():
    """
    Returns list of active, connected network interfaces.
    Identifies default gateway adapter (e.g. Ethernet).
    """
    ifaces = get_available_interfaces()
    return {
        "status": "success",
        "current": capture_engine.interface,
        "interfaces": ifaces
    }


@router.post("/live/set-interface")
async def set_interface_endpoint(req: SetInterfaceRequest):
    """
    Dynamically switches the active network interface adapter.
    Resets the live packet counter and rebinds Scapy sniffing thread.
    """
    capture_engine.set_interface(req.interface)
    return {
        "status": "success",
        "message": f"Active interface changed to {req.interface}",
        "interface": capture_engine.interface,
        "isCapturing": capture_engine.is_capturing
    }


@router.post("/capture/start")
async def start_live_capture(req: Optional[CaptureStartRequest] = None):
    """
    Spawns background daemon thread running Scapy sniff() on network interface
    to passively capture IPsec ESP and IKE control handshakes.
    """
    iface = req.interface if (req and req.interface) else capture_engine.interface
    capture_engine.start(interface=iface)
    return {
        "status": "success",
        "message": f"Live IPsec packet capture started on interface: {capture_engine.interface}",
        "interface": capture_engine.interface,
        "isCapturing": True
    }


@router.post("/capture/stop")
async def stop_live_capture():
    """Halts the active live packet capture background thread."""
    capture_engine.stop()
    return {
        "status": "success",
        "message": "Live IPsec packet capture halted.",
        "isCapturing": False,
        "totalPacketsCaptured": capture_engine.packets
    }


@router.post("/capture/reset")
async def reset_live_capture():
    """
    Hard reset: clears all live packet counters, IPsec flows, IKE sessions,
    threat events, time-series graphs, and resets cryptographic posture to STANDBY (0/100).
    """
    capture_engine.reset()
    return {
        "status": "success",
        "message": "Live capture telemetry and internal packet queues reset to zero.",
        "isCapturing": False,
        "telemetry": capture_engine.get_telemetry()
    }


@router.get("/capture/telemetry")
async def get_live_telemetry():
    """Returns real-time session metrics formatted to match frontend specifications."""
    return capture_engine.get_telemetry()


@router.post("/analyze-pcap")
async def analyze_pcap_endpoint(file: UploadFile = File(...)):
    """
    Accepts multipart .pcap / .pcapng file upload, parses packets via Scapy,
    evaluates cryptographic posture and flows, cleans up the temporary file,
    and returns structured forensic telemetry.
    """
    # 1. Validate file extension
    filename = file.filename or "uploaded_capture.pcap"
    ext = os.path.splitext(filename)[1].lower()
    if ext not in (".pcap", ".pcapng", ".cap"):
        raise HTTPException(
            status_code=400, 
            detail=f"Invalid file extension '{ext}'. Only .pcap and .pcapng captures are supported."
        )

    # 2. Safely create temporary file on disk
    temp_dir = tempfile.gettempdir()
    unique_filename = f"rakshak_{uuid.uuid4().hex}_{filename}"
    temp_file_path = os.path.join(temp_dir, unique_filename)

    try:
        with open(temp_file_path, "wb") as buffer:
            shutil.copyfileobj(file.file, buffer)

        logger.info(f"Received PCAP upload '{filename}' ({os.path.getsize(temp_file_path)} bytes). Starting Scapy dissection.")

        # 3. Dissect PCAP using forensic engine
        results = analyze_pcap(temp_file_path)
        results["name"] = filename
        results["filename"] = filename

        # Return strictly without AI invocation if zero IPsec packets were detected
        if results.get("status") == "NO_IPSEC_TRAFFIC":
            logger.info(f"PCAP '{filename}' contains 0 IPsec packets ({results.get('total_packets', 0)} total). Returning NO_IPSEC_TRAFFIC.")
            return results

        posture_score = results.get("posture", {}).get("score", "N/A") if results.get("posture") else "N/A"
        logger.info(f"PCAP '{filename}' analyzed successfully. Score: {posture_score}/100, Flows: {len(results.get('flows', []))}")
        return results

    except Exception as e:
        logger.error(f"Error during PCAP analysis for '{filename}': {str(e)}")
        raise HTTPException(status_code=500, detail=f"Failed to parse PCAP file: {str(e)}")

    finally:
        # 4. Securely delete the temporary upload file
        if os.path.exists(temp_file_path):
            try:
                os.remove(temp_file_path)
                logger.info(f"Cleaned up temporary upload file: {temp_file_path}")
            except Exception as cleanup_err:
                logger.warning(f"Could not remove temporary file: {cleanup_err}")


@router.post("/generate-remediation", response_model=RemediationResponse)
async def generate_remediation_endpoint(req: RemediationRequest):
    """
    NTRO Cybersecurity AI Cryptographic Remediation Generator
    Calls Groq Llama-3.3-70B-Versatile ONLY if status != NO_IPSEC_TRAFFIC.
    """
    if req.status == "NO_IPSEC_TRAFFIC" or req.score is None or req.posture is None:
        logger.info("Skipping Groq invocation: capture status is NO_IPSEC_TRAFFIC or missing posture.")
        return RemediationResponse(
            remediation_playbook="NO_IPSEC_TRAFFIC: No active IPsec SAs established in trace. AI Remediation playbook generation omitted."
        )

    logger.info(f"Generating remediation playbook for posture score {req.score}/100 with {len(req.threats)} threats.")
    playbook_text = await generate_remediation_playbook(
        score=req.score,
        posture=req.posture,
        threats=req.threats,
        filename=req.filename
    )
    return RemediationResponse(remediation_playbook=playbook_text)
