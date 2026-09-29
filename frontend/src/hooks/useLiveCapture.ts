import { useState, useEffect, useRef, useCallback } from 'react';
import type { CryptoPosture, IPsecFlow, ThreatEvent } from '../types';

export interface CaptureStats {
  packets: number;
  packetsPerSec: number;
  flows: number;
  sessions: number;
}

export interface TrafficDistribution {
  https: number;
  voip: number;
  streaming: number;
  fileTransfer: number;
  other: number;
}

export function useLiveCapture(auditData?: any, setAuditData?: (data: any) => void) {
  const [isCapturing, setIsCapturing] = useState(false);
  const [duration, setDuration] = useState(0);
  const [activeProfileName, setActiveProfileName] = useState<string | null>(null);
  const [backendError, setBackendError] = useState<string | null>(null);

  const wsRef = useRef<WebSocket | null>(null);
  const reconnectTimeoutRef = useRef<any>(null);

  // Core telemetry states - strictly real backend data
  const [captureStats, setCaptureStats] = useState<CaptureStats>({
    packets: 0,
    packetsPerSec: 0,
    flows: 0,
    sessions: 0
  });

  const [cryptoPosture, setCryptoPosture] = useState<CryptoPosture>({
    score: 0,
    grade: 'WAITING' as any,
    ikeVersion: { value: 'N/A' as any, status: 'warning' },
    encryption: { value: 'N/A', status: 'warning' },
    integrity: { value: 'N/A', status: 'warning' },
    dhGroup: { value: 'N/A', status: 'warning' },
    pfs: { value: 'DISABLED' as any, status: 'warning' },
    mode: { value: 'TRANSPORT' as any, status: 'warning' },
  });

  const [traffic, setTraffic] = useState<TrafficDistribution | null>(null);
  const [activeFlows, setActiveFlows] = useState<IPsecFlow[]>([]);
  const [threats, setThreats] = useState<ThreatEvent[]>([]);
  const [timeseries, setTimeseries] = useState<Array<{ time: string; pps: number }>>([]);

  // Hydrate external auditData when passed, or inspect backend state once on startup
  useEffect(() => {
    if (auditData) {
      if (auditData.captureStats || auditData.stats) setCaptureStats(auditData.captureStats || auditData.stats);
      if (auditData.cryptoPosture || auditData.posture) setCryptoPosture(auditData.cryptoPosture || auditData.posture);
      if (auditData.traffic) setTraffic(auditData.traffic);
      if (auditData.activeFlows || auditData.flows) setActiveFlows(auditData.activeFlows || auditData.flows);
      if (auditData.threats) setThreats(auditData.threats);
      if (auditData.timeseries) setTimeseries(auditData.timeseries);
      if (auditData.name) setActiveProfileName(auditData.name);
      setBackendError(null);
    } else {
      // One-time initial status check on load
      fetch('http://localhost:8000/api/capture/telemetry')
        .then(res => {
          if (!res.ok) throw new Error("Backend offline");
          return res.json();
        })
        .then(data => {
          setBackendError(null);
          if (data.isCapturing) {
            setIsCapturing(true);
            setActiveProfileName('LIVE WI-FI INTERFACE TELEMETRY');
          }
          if (data.captureStats || data.stats) setCaptureStats(data.captureStats || data.stats);
          if (data.cryptoPosture || data.posture) setCryptoPosture(data.cryptoPosture || data.posture);
          if (data.activeFlows || data.flows) setActiveFlows(data.activeFlows || data.flows);
          if (data.threats) setThreats(data.threats);
          if (data.traffic && (data.stats?.packets > 0 || data.captureStats?.packets > 0)) setTraffic(data.traffic);
          if (data.timeseries && data.timeseries.length > 0) setTimeseries(data.timeseries);
        })
        .catch(() => {
          setBackendError("Backend Offline - Check FastAPI Server on http://localhost:8000");
        });
    }
  }, [auditData]);

  // Duration counter incremented every second while live capture is active
  useEffect(() => {
    let timer: any = null;
    if (isCapturing) {
      timer = setInterval(() => setDuration(d => d + 1), 1000);
    }
    return () => {
      if (timer) clearInterval(timer);
    };
  }, [isCapturing]);

  // Rate-limited WebSocket live telemetry stream (500ms broadcast from FastAPI)
  useEffect(() => {
    if (!isCapturing) {
      if (reconnectTimeoutRef.current) {
        clearTimeout(reconnectTimeoutRef.current);
        reconnectTimeoutRef.current = null;
      }
      if (wsRef.current) {
        wsRef.current.close();
        wsRef.current = null;
      }
      return;
    }

    let isMounted = true;

    const connectWebSocket = () => {
      if (!isMounted || !isCapturing) return;

      try {
        const socket = new WebSocket('ws://localhost:8000/ws/telemetry');
        wsRef.current = socket;

        socket.onopen = () => {
          if (!isMounted) return;
          setBackendError(null);
        };

        socket.onmessage = (event) => {
          if (!isMounted) return;
          try {
            const data = JSON.parse(event.data);
            if (data.captureStats || data.stats) {
              setCaptureStats(data.captureStats || data.stats);
            }
            if (data.cryptoPosture || data.posture) {
              setCryptoPosture(data.cryptoPosture || data.posture);
            }
            if (data.activeFlows || data.flows) {
              setActiveFlows(data.activeFlows || data.flows);
            }
            if (data.threats) {
              setThreats(data.threats);
            }
            if (data.traffic) {
              setTraffic(data.traffic);
            }
            if (data.timeseries && data.timeseries.length > 0) {
              setTimeseries(data.timeseries);
            }
          } catch (parseErr) {
            console.error("Failed to parse WebSocket telemetry JSON:", parseErr);
          }
        };

        socket.onerror = (err) => {
          if (!isMounted) return;
          console.warn("WebSocket telemetry error:", err);
        };

        socket.onclose = () => {
          if (!isMounted) return;
          if (isCapturing) {
            reconnectTimeoutRef.current = setTimeout(() => {
              if (isMounted && isCapturing) {
                connectWebSocket();
              }
            }, 1000);
          }
        };
      } catch (err) {
        console.error("WebSocket connection failed:", err);
        if (isMounted && isCapturing) {
          reconnectTimeoutRef.current = setTimeout(() => {
            if (isMounted && isCapturing) {
              connectWebSocket();
            }
          }, 1000);
        }
      }
    };

    connectWebSocket();

    return () => {
      isMounted = false;
      if (reconnectTimeoutRef.current) {
        clearTimeout(reconnectTimeoutRef.current);
        reconnectTimeoutRef.current = null;
      }
      if (wsRef.current) {
        wsRef.current.close();
        wsRef.current = null;
      }
    };
  }, [isCapturing]);

  const startLiveCapture = useCallback(async () => {
    try {
      setBackendError(null);
      const res = await fetch('http://localhost:8000/api/capture/start', { 
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ interface: 'Wi-Fi' })
      });
      if (!res.ok) {
        throw new Error(`Backend error: ${res.status}`);
      }
      setIsCapturing(true);
      setActiveProfileName('LIVE WI-FI INTERFACE TELEMETRY');
    } catch (err) {
      console.error("Backend unreachable:", err);
      setBackendError("Backend unreachable: http://localhost:8000");
      setIsCapturing(false);
    }
  }, []);

  const stopLiveCapture = useCallback(async () => {
    if (reconnectTimeoutRef.current) {
      clearTimeout(reconnectTimeoutRef.current);
      reconnectTimeoutRef.current = null;
    }
    if (wsRef.current) {
      wsRef.current.close();
      wsRef.current = null;
    }
    setIsCapturing(false);

    try {
      await fetch('http://localhost:8000/api/capture/stop', { method: 'POST' });
    } catch (err) {
      console.error("Capture stop error:", err);
    } finally {
      setCaptureStats(prev => ({ ...prev, packetsPerSec: 0 }));
    }
  }, []);

  const handleResetToZero = useCallback(async () => {
    if (isCapturing) {
      await stopLiveCapture();
    }
    setDuration(0);
    setCaptureStats({ packets: 0, packetsPerSec: 0, flows: 0, sessions: 0 });
    setCryptoPosture({
      score: 0,
      grade: 'WAITING' as any,
      ikeVersion: { value: 'N/A' as any, status: 'warning' },
      encryption: { value: 'N/A', status: 'warning' },
      integrity: { value: 'N/A', status: 'warning' },
      dhGroup: { value: 'N/A', status: 'warning' },
      pfs: { value: 'DISABLED' as any, status: 'warning' },
      mode: { value: 'TRANSPORT' as any, status: 'warning' },
    });
    setTraffic(null);
    setActiveFlows([]);
    setThreats([]);
    setTimeseries([]);
    setActiveProfileName(null);
    setBackendError(null);
    if (setAuditData) setAuditData(null);
  }, [isCapturing, stopLiveCapture, setAuditData]);

  const formatDuration = (seconds: number) => {
    const h = Math.floor(seconds / 3600).toString().padStart(2, '0');
    const m = Math.floor((seconds % 3600) / 60).toString().padStart(2, '0');
    const s = (seconds % 60).toString().padStart(2, '0');
    return `${h}:${m}:${s}`;
  };

  return {
    isCapturing,
    duration,
    formatDuration,
    activeProfileName,
    backendError,
    setBackendError,
    captureStats,
    cryptoPosture,
    traffic,
    activeFlows,
    threats,
    timeseries,
    startLiveCapture,
    stopLiveCapture,
    handleResetToZero,
    setCaptureStats,
    setCryptoPosture,
    setTraffic,
    setActiveFlows,
    setThreats,
    setTimeseries
  };
}

export type LiveCaptureHook = ReturnType<typeof useLiveCapture>;
