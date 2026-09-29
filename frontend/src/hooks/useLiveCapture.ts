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

export interface NetworkInterfaceInfo {
  name: string;
  description: string;
  ip: string;
  mac: string;
  is_up: boolean;
  is_default: boolean;
}

export function useLiveCapture() {
  const [isCapturing, setIsCapturing] = useState(false);
  const [duration, setDuration] = useState(0);
  const [activeProfileName, setActiveProfileName] = useState<string | null>(null);
  const [backendError, setBackendError] = useState<string | null>(null);

  // Dynamic interface state
  const [availableInterfaces, setAvailableInterfaces] = useState<NetworkInterfaceInfo[]>([]);
  const [selectedInterface, setSelectedInterface] = useState<string>('Ethernet');

  const wsRef = useRef<WebSocket | null>(null);
  const reconnectTimeoutRef = useRef<any>(null);
  const lastPacketTimeRef = useRef<number>(Date.now());

  // Core telemetry states - strictly real backend data
  const [captureStats, setCaptureStats] = useState<CaptureStats>({
    packets: 0,
    packetsPerSec: 0,
    flows: 0,
    sessions: 0
  });

  const [cryptoPosture, setCryptoPosture] = useState<CryptoPosture>({
    score: 0,
    grade: 'STANDBY',
    ikeVersion: { value: 'N/A', status: 'warning' },
    encryption: { value: 'N/A', status: 'warning' },
    integrity: { value: 'N/A', status: 'warning' },
    dhGroup: { value: 'N/A', status: 'warning' },
    pfs: { value: 'DISABLED', status: 'warning' },
    mode: { value: 'N/A', status: 'warning' },
  });

  const [traffic, setTraffic] = useState<TrafficDistribution | null>(null);
  const [activeFlows, setActiveFlows] = useState<IPsecFlow[]>([]);
  const [threats, setThreats] = useState<ThreatEvent[]>([]);
  const [timeseries, setTimeseries] = useState<Array<{ time: string; pps: number }>>([]);

  // 1. Fetch available interfaces and detect default on initial load
  useEffect(() => {
    fetch('http://localhost:8000/api/interfaces')
      .then(res => {
        if (!res.ok) throw new Error("Failed to fetch interfaces");
        return res.json();
      })
      .then(data => {
        const list: NetworkInterfaceInfo[] = Array.isArray(data) ? data : (data.interfaces || []);
        if (list.length > 0) {
          setAvailableInterfaces(list);
          const defaultIface = list.find(i => i.is_default) || list[0];
          setSelectedInterface(data.current || defaultIface.name);
        }
      })
      .catch(err => {
        console.warn("Could not query interfaces:", err);
      });
  }, []);

  // 2. Initial backend status check on load
  useEffect(() => {
    fetch('http://localhost:8000/api/capture/telemetry')
      .then(res => {
        if (!res.ok) throw new Error("Backend offline");
        return res.json();
      })
      .then(data => {
        setBackendError(null);
        if (data.interface) {
          setSelectedInterface(data.interface);
        }
        if (data.isCapturing) {
          setIsCapturing(true);
          const ifaceName = (data.interface || 'Ethernet').toUpperCase();
          setActiveProfileName(`LIVE ${ifaceName} INTERFACE TELEMETRY`);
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
  }, []);

  // 3. Duration counter incremented every second while live capture is active
  useEffect(() => {
    let timer: any = null;
    if (isCapturing) {
      timer = setInterval(() => setDuration(d => d + 1), 1000);
    }
    return () => {
      if (timer) clearInterval(timer);
    };
  }, [isCapturing]);

  // 4. Rate-limited WebSocket live telemetry stream (500ms broadcast from FastAPI)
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
            lastPacketTimeRef.current = Date.now();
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

    // 5. Active Heartbeat Polling Fallback (ensures telemetry stream never freezes)
    const heartbeatInterval = setInterval(async () => {
      if (!isCapturing || !isMounted) return;
      try {
        const res = await fetch('http://localhost:8000/api/capture/telemetry');
        if (res.ok) {
          const data = await res.json();
          // Update telemetry from fallback heartbeat if WebSocket was delayed
          if (Date.now() - lastPacketTimeRef.current > 1500) {
            if (data.captureStats || data.stats) setCaptureStats(data.captureStats || data.stats);
            if (data.cryptoPosture || data.posture) setCryptoPosture(data.cryptoPosture || data.posture);
            if (data.activeFlows || data.flows) setActiveFlows(data.activeFlows || data.flows);
            if (data.threats) setThreats(data.threats);
            if (data.timeseries && data.timeseries.length > 0) setTimeseries(data.timeseries);
          }
        }
      } catch {
        // Heartbeat failure ignored if backend temporarily busy
      }
    }, 1500);

    return () => {
      isMounted = false;
      clearInterval(heartbeatInterval);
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

  // 6. Start Live Capture with specified interface
  const startLiveCapture = useCallback(async (customInterface?: string) => {
    const ifaceToUse = customInterface || selectedInterface || 'Ethernet';
    try {
      setBackendError(null);
      const res = await fetch('http://localhost:8000/api/capture/start', { 
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ interface: ifaceToUse })
      });
      if (!res.ok) {
        throw new Error(`Backend error: ${res.status}`);
      }
      const data = await res.json();
      setIsCapturing(true);
      if (data.interface) setSelectedInterface(data.interface);
      setActiveProfileName(`LIVE ${(data.interface || ifaceToUse).toUpperCase()} INTERFACE TELEMETRY`);
    } catch (err) {
      console.error("Backend unreachable:", err);
      setBackendError("Backend unreachable: http://localhost:8000");
      setIsCapturing(false);
    }
  }, [selectedInterface]);

  // 7. Stop Live Capture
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

  // 8. Dynamic Interface Switcher with Re-binding
  const switchInterface = useCallback(async (newInterface: string) => {
    setSelectedInterface(newInterface);
    try {
      setBackendError(null);
      const res = await fetch('http://localhost:8000/api/live/set-interface', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ interface: newInterface })
      });
      if (res.ok) {
        const data = await res.json();
        // Reset live counters and buffer for the new interface
        setCaptureStats({ packets: 0, packetsPerSec: 0, flows: 0, sessions: 0 });
        setTimeseries([]);
        if (data.isCapturing) {
          setIsCapturing(true);
          setActiveProfileName(`LIVE ${newInterface.toUpperCase()} INTERFACE TELEMETRY`);
        }
      }
    } catch (err) {
      console.warn("Error setting interface:", err);
    }
  }, []);

  // 9. Reset Telemetry Buffer
  const handleResetToZero = useCallback(async () => {
    try {
      // 1. Send hard flush command to FastAPI backend
      await fetch('http://localhost:8000/api/capture/reset', { method: 'POST' });
    } catch (err) {
      console.warn("Notice: could not reach /api/capture/reset:", err);
    }

    if (isCapturing) {
      await stopLiveCapture();
    }

    setDuration(0);
    setCaptureStats({ packets: 0, packetsPerSec: 0, flows: 0, sessions: 0 });
    setCryptoPosture({
      score: 0,
      grade: 'STANDBY',
      ikeVersion: { value: 'N/A', status: 'warning' },
      encryption: { value: 'N/A', status: 'warning' },
      integrity: { value: 'N/A', status: 'warning' },
      dhGroup: { value: 'N/A', status: 'warning' },
      pfs: { value: 'DISABLED', status: 'warning' },
      mode: { value: 'N/A', status: 'warning' },
    });
    setTraffic(null);
    setActiveFlows([]);
    setThreats([]);
    setTimeseries([]);
    setActiveProfileName(null);
    setBackendError(null);
  }, [isCapturing, stopLiveCapture]);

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
    availableInterfaces,
    selectedInterface,
    switchInterface,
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
