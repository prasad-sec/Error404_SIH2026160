export const INITIAL_AUDIT_DATA = {
  pcapName: "live_tap_capture.pcap",
  fileSize: "0 MB",
  packetsCount: 0,
  captureDuration: "00:00:00",
  analyst: "SYSTEM_AGENT_AI (FASTAPI-SCAPY)",
  timestamp: new Date().toISOString(),
  targetGateway: "0.0.0.0",
  remoteGateway: "0.0.0.0",
  posture: {
    score: 0,
    maxScore: 100,
    grade: "WAITING",
    status: "IDLE",
    color: "#6b7280",
    criticalCount: 0,
    highCount: 0,
    mediumCount: 0,
    complianceStatus: "WAITING",
    complianceFrameworks: [],
    deductions: []
  },
  telemetry: [],
  aiInference: [],
  securityAssociations: [],
  flows: [],
  threats: []
};
