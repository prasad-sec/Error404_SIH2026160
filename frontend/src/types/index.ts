export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';

export interface CryptoPosture {
  score: number; // 0 - 100
  grade: 'PASS' | 'MODERATE' | 'CRITICAL' | 'STANDBY' | 'WAITING' | 'N/A';
  ikeVersion: { value: 'IKEv1' | 'IKEv2' | 'N/A'; status: 'secure' | 'warning' | 'critical' };
  encryption: { value: string; status: 'secure' | 'warning' | 'critical' };
  integrity: { value: string; status: 'secure' | 'warning' | 'critical' };
  dhGroup: { value: string; status: 'secure' | 'warning' | 'critical' };
  pfs: { value: 'ENABLED' | 'DISABLED' | 'N/A'; status: 'secure' | 'warning' | 'critical' };
  mode: { value: 'TUNNEL' | 'TRANSPORT' | 'N/A' | 'DISABLED'; status: 'secure' | 'warning' | 'critical' };
}

export interface IPsecFlow {
  id: string; // e.g., 'F102'
  sourceIp: string;
  destIp: string;
  protocol: 'ESP' | 'AH' | 'IKE';
  spi: string; // e.g., '0x82A1'
  classification: 'VoIP' | 'HTTPS' | 'Streaming' | 'File Transfer' | 'Unknown';
  confidence: number; // 0 - 100
  status: 'secure' | 'warning' | 'critical';
  packetCount: number;
  byteCount: number;
  avgPacketSize: number;
  avgIatMs: number;
  burstRatio: number;
}

export interface ThreatEvent {
  id: string;
  severity: Severity;
  title: string;
  flowId: string;
  timestamp: string;
  details?: Record<string, any>;
}
