import React, { useState, useEffect } from 'react';
import { 
  ShieldAlert, 
  Upload, 
  Radio, 
  Activity, 
  Terminal, 
  FileCode2, 
  Layers, 
  Sparkles,
  Download,
  AlertTriangle,
  RefreshCw
} from 'lucide-react';

export default function Header({ 
  onOpenUpload, 
  onExportReport, 
  onSimulateReaudit, 
  isAnalyzing, 
  pcapName 
}) {
  const [time, setTime] = useState('');
  const [threatPulse, setThreatPulse] = useState(true);

  useEffect(() => {
    const updateTime = () => {
      const now = new Date();
      const utcString = now.toUTCString().split(' ')[4];
      const istString = now.toLocaleTimeString('en-IN', { hour12: false });
      setTime(`UTC ${utcString} | IST ${istString}`);
    };
    updateTime();
    const interval = setInterval(updateTime, 1000);
    return () => clearInterval(interval);
  }, []);

  return (
    <header className="relative border-b border-slate-800/90 bg-[#070b14]/95 backdrop-blur-md sticky top-0 z-40">
      {/* Top micro-ticker / tactical status line */}
      <div className="px-4 py-1 bg-slate-950/80 border-b border-slate-800/50 flex flex-wrap items-center justify-between text-[11px] font-mono tracking-wider text-slate-400">
        <div className="flex items-center gap-3">
          <span className="flex items-center gap-1.5 text-red-400 font-semibold">
            <span className="relative flex h-2 w-2">
              <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-red-400 opacity-75"></span>
              <span className="relative inline-flex rounded-full h-2 w-2 bg-red-500"></span>
            </span>
            DEFCON 2 // CRITICAL THREAT ACTIVE
          </span>
          <span className="text-slate-600">|</span>
          <span className="text-cyan-400/90 flex items-center gap-1">
            <Radio className="w-3 h-3 animate-pulse text-cyan-400" />
            SNIFFER: TAP0 [PROMISCUOUS]
          </span>
          <span className="text-slate-600 hidden md:inline">|</span>
          <span className="text-slate-400 hidden md:inline">
            INGEST ENGINE: DPDK v23.11-FASTPATH
          </span>
        </div>

        <div className="flex items-center gap-3">
          <span className="text-emerald-400 font-mono hidden sm:inline">
            GROQ LPU™ READY (LLAMA-3-70B)
          </span>
          <span className="text-slate-600 hidden sm:inline">|</span>
          <span className="text-amber-300 font-mono font-medium">
            {time || 'SYNCHRONIZING CLOCK...'}
          </span>
        </div>
      </div>

      {/* Main Tactical Header */}
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-3.5 flex flex-col md:flex-row md:items-center md:justify-between gap-4">
        {/* Branding & Subtitle */}
        <div className="flex items-center gap-3.5">
          <div className="relative p-2.5 rounded-lg bg-red-950/40 border border-red-500/40 shadow-[0_0_15px_rgba(239,68,68,0.25)] flex items-center justify-center">
            <ShieldAlert className="w-7 h-7 text-red-500 animate-pulse" />
            <div className="absolute -top-1 -right-1 w-2.5 h-2.5 bg-red-500 rounded-full border border-black"></div>
          </div>

          <div>
            <div className="flex items-center gap-2.5">
              <h1 className="text-xl sm:text-2xl font-bold font-tactical tracking-wider text-white uppercase flex items-center gap-2">
                <span>Project RAKSHAK</span>
                <span className="text-cyan-400 font-normal">//</span>
                <span className="text-slate-300 text-lg sm:text-xl font-mono font-medium">IPSEC DEFENSE AUDITOR</span>
              </h1>
              <span className="hidden sm:inline-block px-2 py-0.5 text-[10px] font-mono uppercase tracking-widest bg-red-950/70 border border-red-500/60 text-red-300 rounded font-semibold">
                AUDIT MODE
              </span>
            </div>
            
            <div className="flex items-center gap-2 text-xs font-mono text-slate-400 mt-0.5">
              <span className="text-cyan-400 font-semibold tracking-wide">NTRO PS-26160</span>
              <span className="text-slate-600">•</span>
              <span className="text-slate-400">Securing the Unseen</span>
              <span className="text-slate-600">•</span>
              <span className="text-slate-500 truncate max-w-[200px] sm:max-w-[280px]" title={pcapName}>
                FILE: <span className="text-slate-300">{pcapName}</span>
              </span>
            </div>
          </div>
        </div>

        {/* Right Action Bar */}
        <div className="flex items-center flex-wrap gap-2.5">
          {/* Quick Rescan / Sample toggle button */}
          <button
            onClick={onSimulateReaudit}
            disabled={isAnalyzing}
            className="flex items-center gap-1.5 px-3 py-2 rounded bg-slate-900 border border-slate-700 hover:border-slate-500 text-slate-300 hover:text-white text-xs font-mono transition-all disabled:opacity-50"
            title="Re-run deep cryptographic inspection"
          >
            <RefreshCw className={`w-3.5 h-3.5 text-cyan-400 ${isAnalyzing ? 'animate-spin' : ''}`} />
            <span className="hidden sm:inline">RE-SCAN</span>
          </button>

          {/* Export Audit Report */}
          <button
            onClick={onExportReport}
            className="flex items-center gap-1.5 px-3 py-2 rounded bg-slate-900/90 border border-slate-700 hover:border-cyan-500/60 text-slate-300 hover:text-cyan-300 text-xs font-mono transition-all"
            title="Export STIX 2.1 & Defense Audit JSON"
          >
            <Download className="w-3.5 h-3.5 text-cyan-400" />
            <span className="hidden sm:inline">EXPORT REPORT</span>
          </button>

          {/* Upload Button with tactical glowing border */}
          <button
            onClick={onOpenUpload}
            className="relative group overflow-hidden flex items-center gap-2.5 px-4 py-2 rounded-lg bg-gradient-to-r from-red-950/80 via-slate-900 to-cyan-950/80 border border-red-500/70 hover:border-cyan-400 text-slate-100 text-xs font-mono font-semibold tracking-wider transition-all duration-300 shadow-[0_0_15px_rgba(239,68,68,0.25)] hover:shadow-[0_0_20px_rgba(6,182,212,0.4)]"
          >
            <div className="absolute inset-0 bg-gradient-to-r from-red-600/10 to-cyan-600/10 opacity-0 group-hover:opacity-100 transition-opacity"></div>
            <div className="relative flex items-center gap-2">
              <div className="p-1 rounded bg-red-900/50 border border-red-500/40 text-red-300 group-hover:text-cyan-300 group-hover:border-cyan-400/50 transition-colors">
                <Upload className="w-3.5 h-3.5" />
              </div>
              <div className="text-left">
                <div className="text-[11px] font-bold tracking-wider text-red-200 group-hover:text-cyan-200 uppercase">
                  Upload .pcap / .pcapng
                </div>
                <div className="text-[9px] text-slate-400 font-mono">
                  Drag & Drop Zone or Inspect
                </div>
              </div>
            </div>
          </button>
        </div>
      </div>
    </header>
  );
}
