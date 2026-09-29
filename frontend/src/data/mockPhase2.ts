import { IPsecFlow, ThreatEvent } from '../types';

// Real telemetry from backend Scapy ingestion is used instead of simulation
export const mockFlows: IPsecFlow[] = [];
export const mockThreats: ThreatEvent[] = [];
export const mockGraphData: Array<{ time: string; pps: number }> = [];
