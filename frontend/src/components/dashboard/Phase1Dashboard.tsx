import React, { useState } from 'react';
import { 
  ShieldCheck, 
  CheckCircle2, 
  AlertTriangle, 
  XCircle, 
  Network, 
  RotateCcw, 
  Activity,
  Radio
} from 'lucide-react';
import { 
  NetworkActivityGraph, 
  LiveThreatEvents, 
  ActiveFlowsTable 
} from './Phase2Extensions';
import { useLiveCapture, type LiveCaptureHook } from '../../hooks/useLiveCapture';
import { FileText } from 'lucide-react';
import ForensicReportView from '../ForensicReportView';

interface Phase1DashboardProps {
  auditData?: any;
  setAuditData?: (data: any) => void;
  liveCapture?: LiveCaptureHook;
  onNavigateTab?: (tab: string) => void;
}

export default function Phase1Dashboard({ 
  auditData, 
  setAuditData,
  liveCapture: externalLiveCapture,
  onNavigateTab
}: Phase1DashboardProps) {
  // If parent Shell provides the centralized hook, use it; otherwise fallback
  const fallbackLiveCapture = useLiveCapture();
  const liveCapture = externalLiveCapture || fallbackLiveCapture;

  const {
    isCapturing,
    activeProfileName,
    selectedInterface,
    backendError,
    setBackendError,
    captureStats: stats,
    cryptoPosture: posture,
    traffic: trafficDistribution,
    activeFlows,
    threats: threatEvents,
    timeseries: timeseriesData,
    handleResetToZero
  } = liveCapture;

  const [showReport, setShowReport] = useState(false);

  if (showReport) {
    const currentTelemetry = {
      status: stats.flows > 0 || stats.sessions > 0 ? "IPSEC_DETECTED" : "NO_IPSEC_TRAFFIC",
      filename: `LIVE_CAPTURE_${selectedInterface}_${new Date().toISOString().slice(0, 10)}`,
      stats: stats,
      flows: activeFlows,
      threats: threatEvents,
      posture: posture
    };
    return (
      <div className="w-full relative z-10 animate-fadeIn">
        <ForensicReportView 
          data={currentTelemetry} 
          onClose={() => setShowReport(false)} 
        />
      </div>
    );
  }

  const isZeroState = stats.flows === 0 && stats.sessions === 0;
  const isScanningZeroState = isCapturing && isZeroState;

  const getParamDisplay = (label: string, data?: { value: string; status: string }) => {
    if (isZeroState || !isCapturing) {
      if (label === 'PFS') return { value: 'DISABLED', status: 'warning' };
      return { value: 'N/A', status: 'warning' };
    }
    let val = data?.value || (label === 'PFS' ? 'DISABLED' : 'N/A');
    if (label === 'MODE' && val === 'TRANSPORT' && stats.flows === 0) {
      val = 'N/A';
    }
    return {
      value: val,
      status: data?.status || 'warning'
    };
  };

  const StatusIcon = ({ status }: { status: string }) => {
    switch (status) {
      case 'secure': return <CheckCircle2 className="w-4 h-4 text-emerald-400" />;
      case 'warning': return <AlertTriangle className="w-4 h-4 text-amber-400/80" />;
      case 'critical': return <XCircle className="w-4 h-4 text-rose-400" />;
      default: return <AlertTriangle className="w-4 h-4 text-slate-500" />;
    }
  };

  const getGradeBadge = (grade: string, score: number) => {
    if (score === 0) {
      return (
        <span className="px-3 py-1 rounded-full text-xs font-mono font-bold tracking-widest bg-white/[0.03] text-slate-400 border border-white/[0.08]">
          STANDBY
        </span>
      );
    }
    if (score >= 85) {
      return (
        <span className="px-3 py-1 rounded-full text-xs font-mono font-bold tracking-widest bg-emerald-500/20 text-emerald-400 border border-emerald-500/30 shadow-[0_0_12px_rgba(16,185,129,0.2)]">
          PASS (SECURE)
        </span>
      );
    }
    if (score >= 60) {
      return (
        <span className="px-3 py-1 rounded-full text-xs font-mono font-bold tracking-widest bg-amber-500/20 text-amber-400 border border-amber-500/30 shadow-[0_0_12px_rgba(245,158,11,0.2)]">
          MODERATE RISK
        </span>
      );
    }
    return (
      <span className="px-3 py-1 rounded-full text-xs font-mono font-bold tracking-widest bg-rose-500/20 text-rose-400 border border-rose-500/30 shadow-[0_0_12px_rgba(239,68,68,0.2)]">
        CRITICAL RISK
      </span>
    );
  };

  return (
    <div className="flex flex-col gap-6 w-full max-w-7xl mx-auto text-slate-200 relative z-10">
      
      {/* Strict Backend Offline Error Banner */}
      {backendError && (
        <div className="bg-rose-500/10 backdrop-blur-xl border border-rose-500/40 rounded-xl p-3.5 px-4 flex items-center justify-between gap-4 text-xs font-mono text-rose-300 shadow-2xl animate-pulse">
          <div className="flex items-center gap-3">
            <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0" />
            <span className="font-bold tracking-wider uppercase">
              {backendError}
            </span>
          </div>
          <button 
            onClick={() => setBackendError(null)}
            className="text-slate-400 hover:text-white px-2 py-0.5 rounded bg-rose-500/20 text-rose-200 text-[10px] uppercase font-bold tracking-widest cursor-pointer"
          >
            DISMISS
          </button>
        </div>
      )}

      {/* Real Backend Source & Reset Bar */}
      <div className="bg-black/60 backdrop-blur-md border border-white/10 shadow-2xl rounded-xl p-3 px-5 flex flex-wrap items-center justify-between gap-3 text-xs font-mono">
        <div className="flex items-center gap-2.5 text-slate-400">
          <Activity className="w-4 h-4 text-cyan-400 shrink-0" />
          <span className="font-semibold uppercase tracking-wider text-slate-400 text-[11px]">Telemetry Source:</span>
          <span className="text-cyan-300 font-bold">
            {isCapturing ? `LIVE ${(selectedInterface || 'Ethernet').toUpperCase()} SCAPY ENGINE (http://localhost:8000)` : activeProfileName ? activeProfileName : "PASSIVE INTERFACE READY"}
          </span>
          {isCapturing && (
            <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full bg-cyan-500/10 border border-cyan-500/25 text-[10px] text-cyan-400 font-bold">
              <span className="w-1.5 h-1.5 rounded-full bg-cyan-400 animate-ping"></span>
              ACTIVE
            </span>
          )}
        </div>

        <div className="flex items-center gap-2.5">
          {stats.flows > 0 && (
            <button
              onClick={() => setShowReport(true)}
              className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyan-500/10 hover:bg-cyan-500/20 border border-cyan-500/30 text-cyan-300 hover:text-cyan-200 transition-all text-[11px] cursor-pointer font-bold shadow-[0_0_12px_rgba(6,182,212,0.15)]"
              title="Open the AI-reasoned Forensic Dossier Report"
            >
              <FileText className="w-3.5 h-3.5 text-cyan-400" />
              <span>GENERATE AUDIT REPORT</span>
            </button>
          )}

          <button
            onClick={handleResetToZero}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-white/[0.03] hover:bg-white/[0.08] border border-white/[0.08] text-slate-400 hover:text-slate-200 transition-colors text-[11px] cursor-pointer"
            title="Clear and reset dashboard to zero state"
          >
            <RotateCcw className="w-3.5 h-3.5" />
            <span>Reset Telemetry</span>
          </button>
        </div>
      </div>

      {/* Capture Statistics Row - 4 Glassmorphic Cards */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        {[
          { label: 'PACKETS', value: stats.packets.toLocaleString() },
          { label: 'PACKETS/SEC', value: stats.packetsPerSec.toString() },
          { label: 'IPSEC FLOWS', value: stats.flows.toString() },
          { label: 'IKE SESSIONS', value: stats.sessions.toString() },
        ].map((item, i) => (
          <div 
            key={i} 
            className="bg-black/60 backdrop-blur-md border border-white/10 shadow-2xl rounded-xl p-5 flex flex-col justify-center hover:border-cyan-500/30 transition-all duration-300 group"
          >
            <div className="text-[10px] text-slate-400 font-mono tracking-widest uppercase mb-1.5 flex items-center justify-between">
              <span>{item.label}</span>
              {isCapturing && <span className="w-1 h-1 rounded-full bg-cyan-400/50 group-hover:bg-cyan-400 transition-colors"></span>}
            </div>
            <div className="text-2xl font-mono text-white font-light tracking-tight">{item.value}</div>
          </div>
        ))}
      </div>

      {/* 2-Column Primary Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        
        {/* Left: Cryptographic Posture Card */}
        <div className="bg-black/60 backdrop-blur-md border border-white/10 shadow-2xl rounded-xl p-6 flex flex-col">
          <div className="flex items-center justify-between mb-4">
            <div className="flex items-center gap-2">
              <ShieldCheck className="w-5 h-5 text-cyan-400" />
              <h3 className="font-bold tracking-wide uppercase text-sm text-white font-mono">CRYPTOGRAPHIC POSTURE</h3>
            </div>
            <span className="text-[10px] font-mono text-slate-400 uppercase tracking-widest px-2 py-0.5 rounded bg-white/[0.03] border border-white/[0.06]">
              NIST SP 800-77r1
            </span>
          </div>

          {/* Scanning Zero-State vs Standard Score Display */}
          {isScanningZeroState ? (
            <div className="flex items-center justify-between bg-white/[0.02] border border-cyan-500/25 rounded-xl p-4 mb-6 relative overflow-hidden shadow-inner">
              <div className="absolute inset-0 bg-gradient-to-r from-cyan-500/5 via-transparent to-transparent pointer-events-none"></div>
              <div className="flex items-center gap-4">
                <div className="relative flex items-center justify-center w-12 h-12 rounded-full bg-cyan-500/10 border border-cyan-500/30 shrink-0">
                  <span className="w-3 h-3 rounded-full bg-cyan-400 animate-ping absolute"></span>
                  <ShieldCheck className="w-6 h-6 text-cyan-400 relative z-10 drop-shadow-[0_0_8px_rgba(6,182,212,0.8)]" />
                </div>
                <div>
                  <div className="text-sm font-mono font-bold text-cyan-300 tracking-wider flex items-center gap-2">
                    LISTENING ON {(selectedInterface || 'Ethernet').toUpperCase()}...
                    <span className="w-1.5 h-1.5 rounded-full bg-cyan-400 animate-pulse"></span>
                  </div>
                  <div className="text-[11px] font-mono text-slate-400 mt-0.5">
                    (Awaiting IPsec/ESP traffic)
                  </div>
                </div>
              </div>
              <div className="flex flex-col items-end gap-1 shrink-0">
                <span className="px-2.5 py-0.5 rounded-full text-[10px] font-mono font-bold tracking-widest bg-cyan-500/10 text-cyan-300 border border-cyan-500/30 animate-pulse">
                  SNIFFER ARMED
                </span>
                <span className="text-[9px] font-mono text-slate-500">UDP 500 / 4500</span>
              </div>
            </div>
          ) : (
            <div className="flex items-center gap-6 mb-6 bg-white/[0.02] rounded-xl p-4 border border-white/[0.06]">
              <div className="text-4xl font-mono font-light text-white">
                {isZeroState ? 0 : posture.score} <span className="text-xl text-slate-500">/ 100</span>
              </div>
              <div className="h-10 w-px bg-white/[0.08]"></div>
              <div>
                {getGradeBadge(isZeroState ? 'STANDBY' : posture.grade, isZeroState ? 0 : posture.score)}
              </div>
            </div>
          )}

          {/* Cryptographic Parameters Breakdown */}
          <div className="flex-1 flex flex-col gap-2.5">
            {[
              { label: 'IKE VERSION', data: posture.ikeVersion },
              { label: 'ENCRYPTION', data: posture.encryption },
              { label: 'INTEGRITY', data: posture.integrity },
              { label: 'DH GROUP', data: posture.dhGroup },
              { label: 'PFS', data: posture.pfs },
              { label: 'MODE', data: posture.mode },
            ].map((item, i) => {
              const display = getParamDisplay(item.label, item.data);
              return (
                <div key={i} className="flex items-center justify-between py-2 border-b border-white/[0.04] last:border-0">
                  <span className="text-xs font-mono text-slate-400 tracking-wider">{item.label}</span>
                  <div className="flex items-center gap-3">
                    <span className="text-sm font-mono text-slate-200">{display.value}</span>
                    <StatusIcon status={display.status} />
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        {/* Right: Traffic Classification Card */}
        <div className="bg-black/60 backdrop-blur-md border border-white/10 shadow-2xl rounded-xl p-6 flex flex-col">
          <div className="flex justify-between items-center mb-2">
            <div className="flex items-center gap-2">
              <Network className="w-5 h-5 text-cyan-400" />
              <h3 className="font-bold tracking-wide uppercase text-sm text-white font-mono">TRAFFIC CLASSIFICATION</h3>
            </div>
            <span className={`px-2.5 py-0.5 rounded-full border text-[10px] font-mono tracking-widest ${
              isCapturing && (stats.flows === 0 && stats.sessions === 0)
                ? 'bg-amber-500/20 text-amber-400 border-amber-500/30 font-bold'
                : isCapturing
                ? 'bg-emerald-500/20 text-emerald-400 border-emerald-500/30 font-bold' 
                : 'bg-white/[0.03] text-slate-400 border-white/[0.08]'
            }`}>
              {isCapturing && (stats.flows === 0 && stats.sessions === 0) ? 'STANDBY' : isCapturing ? 'ACTIVE' : 'IDLE'}
            </span>
          </div>
          <p className="text-xs text-slate-400 mb-6 font-mono">
            Metadata-inferred payload categories (zero ESP decryption)
          </p>

          {/* Segmented visual progress distribution OR Scanning Zero-State */}
          {trafficDistribution && isCapturing ? (
            <div className="flex-1 flex flex-col justify-between gap-6">
              
              {/* Stacked Progress Bar */}
              <div>
                <div className="h-5 w-full bg-white/[0.03] rounded-lg overflow-hidden flex border border-white/[0.08]">
                  <div 
                    style={{ width: `${trafficDistribution.https}%` }} 
                    className="bg-cyan-500 hover:brightness-110 transition-all cursor-pointer"
                    title={`HTTPS: ${trafficDistribution.https}%`}
                  />
                  <div 
                    style={{ width: `${trafficDistribution.voip}%` }} 
                    className="bg-amber-500 hover:brightness-110 transition-all cursor-pointer"
                    title={`VoIP: ${trafficDistribution.voip}%`}
                  />
                  <div 
                    style={{ width: `${trafficDistribution.streaming}%` }} 
                    className="bg-purple-500 hover:brightness-110 transition-all cursor-pointer"
                    title={`Streaming: ${trafficDistribution.streaming}%`}
                  />
                  <div 
                    style={{ width: `${trafficDistribution.fileTransfer}%` }} 
                    className="bg-blue-500 hover:brightness-110 transition-all cursor-pointer"
                    title={`File Transfer: ${trafficDistribution.fileTransfer}%`}
                  />
                  <div 
                    style={{ width: `${trafficDistribution.other}%` }} 
                    className="bg-slate-600 hover:brightness-110 transition-all cursor-pointer"
                    title={`Other: ${trafficDistribution.other}%`}
                  />
                </div>

                <div className="flex justify-between text-[10px] font-mono text-slate-500 mt-2">
                  <span>0%</span>
                  <span>Payload Volume Distribution</span>
                  <span>100%</span>
                </div>
              </div>

              {/* Categorical Breakdown Grid */}
              <div className="grid grid-cols-2 gap-3 text-xs font-mono">
                <div className="p-3 bg-white/[0.02] border border-white/[0.05] rounded-xl flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <span className="w-2.5 h-2.5 rounded-full bg-cyan-500"></span>
                    <span className="text-slate-300">HTTPS / Web</span>
                  </div>
                  <span className="font-bold text-cyan-400">{trafficDistribution.https}%</span>
                </div>

                <div className="p-3 bg-white/[0.02] border border-white/[0.05] rounded-xl flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <span className="w-2.5 h-2.5 rounded-full bg-amber-500"></span>
                    <span className="text-slate-300">VoIP (SIP/RTP)</span>
                  </div>
                  <span className="font-bold text-amber-400">{trafficDistribution.voip}%</span>
                </div>

                <div className="p-3 bg-white/[0.02] border border-white/[0.05] rounded-xl flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <span className="w-2.5 h-2.5 rounded-full bg-purple-500"></span>
                    <span className="text-slate-300">Streaming Media</span>
                  </div>
                  <span className="font-bold text-purple-400">{trafficDistribution.streaming}%</span>
                </div>

                <div className="p-3 bg-white/[0.02] border border-white/[0.05] rounded-xl flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <span className="w-2.5 h-2.5 rounded-full bg-blue-500"></span>
                    <span className="text-slate-300">File Transfer</span>
                  </div>
                  <span className="font-bold text-blue-400">{trafficDistribution.fileTransfer}%</span>
                </div>
              </div>

            </div>
          ) : (
            /* Standby Idle State */
            <div className="flex-1 flex flex-col items-center justify-center border border-white/[0.06] rounded-xl p-8 text-center bg-white/[0.01] text-slate-500 font-mono text-xs gap-3">
              <Network className="w-8 h-8 text-slate-700" />
              <span className="text-slate-400 tracking-wider">CAPTURE STOPPED // PASSIVE INTERFACE IDLE</span>
              <span className="text-[10px] text-slate-600">Click &ldquo;START LIVE CAPTURE&rdquo; in the top navigation bar to begin passive monitoring.</span>
            </div>
          )}

          <div className="mt-6 pt-4 border-t border-white/[0.06] text-[10px] text-slate-500 font-mono leading-relaxed">
            * Classification derived from flow metadata: packet length variance, IAT statistics, and directional burst ratios.
          </div>
        </div>

      </div>

      {/* Phase 2: Threat Engine & Dynamic Activity Graph */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 mt-2">
        <NetworkActivityGraph 
          auditData={auditData} 
          timeseriesData={timeseriesData} 
          isCapturing={isCapturing}
        />
        <LiveThreatEvents 
          auditData={auditData} 
          threatsData={threatEvents} 
          isCapturing={isCapturing}
        />
      </div>

      {/* Active IPsec Flows Table */}
      <div className="mt-2 w-full">
        <ActiveFlowsTable 
          auditData={auditData} 
          flowsData={activeFlows} 
          isCapturing={isCapturing}
        />
      </div>

    </div>
  );
}
