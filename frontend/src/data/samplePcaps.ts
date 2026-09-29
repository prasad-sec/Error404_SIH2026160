import { IPsecFlow, ThreatEvent, CryptoPosture } from '../types';

export interface TrafficBreakdown {
  https: number;
  voip: number;
  streaming: number;
  fileTransfer: number;
  other: number;
}

export interface AuditDataPackage {
  name: string;
  stats: {
    packets: number;
    packetsPerSec: number;
    flows: number;
    sessions: number;
  };
  posture: CryptoPosture;
  traffic: TrafficBreakdown;
  flows: IPsecFlow[];
  threats: ThreatEvent[];
  timeseries: Array<{ time: string; pps: number }>;
}

export const EMPTY_AUDIT_DATA: AuditDataPackage = {
  name: 'No Active Capture',
  stats: {
    packets: 0,
    packetsPerSec: 0,
    flows: 0,
    sessions: 0
  },
  posture: {
    score: 0,
    grade: 'WAITING' as any,
    ikeVersion: { value: 'N/A' as any, status: 'warning' },
    encryption: { value: 'N/A', status: 'warning' },
    integrity: { value: 'N/A', status: 'warning' },
    dhGroup: { value: 'N/A', status: 'warning' },
    pfs: { value: 'DISABLED' as any, status: 'warning' },
    mode: { value: 'TRANSPORT' as any, status: 'warning' }
  },
  traffic: {
    https: 0,
    voip: 0,
    streaming: 0,
    fileTransfer: 0,
    other: 0
  },
  threats: [],
  flows: [],
  timeseries: []
};

// Aliases kept for type-compatibility with zero mock arrays
export const VULNERABLE_IKEV1_SAMPLE = EMPTY_AUDIT_DATA;
export const HARDENED_IKEV2_SAMPLE = EMPTY_AUDIT_DATA;
