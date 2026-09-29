import React, { useState } from 'react';
import { 
  LayoutDashboard, 
  FileText, 
  BarChart, 
  ShieldCheck,
  X,
  Wifi,
  Play,
  Square,
  RotateCcw,
  Terminal,
  Cpu,
  Network,
  ChevronDown
} from 'lucide-react';
import Phase1Dashboard from './dashboard/Phase1Dashboard';
import LandingWorkspace from './LandingWorkspace';
import ForensicReportView from './ForensicReportView';
import { useLiveCapture } from '../hooks/useLiveCapture';

export default function Shell() {
  const [activeTab, setActiveTab] = useState('Dashboard');
  const [auditData, setAuditData] = useState<any>(null);
  const [isSidebarOpen, setIsSidebarOpen] = useState(false);

  // Centralized isolated live capture telemetry hook
  const liveCapture = useLiveCapture();
  const {
    isCapturing,
    duration,
    formatDuration,
    activeProfileName,
    selectedInterface,
    availableInterfaces,
    switchInterface,
    startLiveCapture,
    stopLiveCapture,
    handleResetToZero,
    captureStats
  } = liveCapture;

  const handleInvestigation = (data: any) => {
    setAuditData(data);
    setActiveTab('PCAP Analysis');
  };

  return (
    <div className="relative min-h-screen w-full bg-transparent text-slate-200 overflow-x-hidden selection:bg-cyan-500/20 selection:text-cyan-200 font-sans">
      
      {/* 2. FLOATING GLASSMORPHIC COLLAPSIBLE SIDEBAR DRAWER */}
      {/* Backdrop overlay */}
      {isSidebarOpen && (
        <div 
          onClick={() => setIsSidebarOpen(false)}
          className="fixed inset-0 z-40 bg-black/70 backdrop-blur-sm transition-opacity duration-300 animate-fadeIn"
          aria-hidden="true"
        />
      )}

      {/* Sidebar Drawer */}
      <aside 
        className={`fixed top-0 left-0 bottom-0 w-72 z-50 bg-black/85 backdrop-blur-2xl border-r border-white/[0.08] shadow-[0_0_50px_rgba(0,0,0,0.9)] flex flex-col transition-transform duration-300 ease-in-out ${
          isSidebarOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        {/* Drawer Header */}
        <div className="p-6 border-b border-white/[0.06] flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="relative w-9 h-9 rounded-lg bg-cyan-500/10 border border-cyan-500/30 flex items-center justify-center shadow-[0_0_15px_rgba(6,182,212,0.25)]">
              <ShieldCheck className="w-5 h-5 text-cyan-400 drop-shadow-[0_0_6px_rgba(6,182,212,0.6)]" />
              <span className="absolute -top-0.5 -right-0.5 w-2 h-2 rounded-full bg-cyan-400 animate-ping"></span>
            </div>
            <div>
              <div className="text-base font-mono font-black tracking-[0.25em] text-white">RAKSHAK</div>
              <div className="text-[10px] font-mono text-cyan-300 font-bold uppercase tracking-[0.2em]">SURAKSHA • VIGYAN • NIDHANA</div>
              <div className="text-[8px] font-mono text-cyan-400/70 uppercase tracking-wider">Sovereign Cryptographic Intelligence &amp; IPsec Forensics</div>
            </div>
          </div>
          <button 
            onClick={() => setIsSidebarOpen(false)}
            className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-white/[0.05] transition-colors cursor-pointer"
            title="Close Sidebar"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Navigation Tabs */}
        <div className="flex-1 px-4 py-6 space-y-2 overflow-y-auto custom-scrollbar">
          <div className="text-[10px] font-mono uppercase tracking-widest text-slate-500 px-3 mb-2 font-semibold">
            Intelligence Modules
          </div>
          {[
            { id: 'Dashboard', icon: LayoutDashboard, label: 'Live SOC Dashboard' },
            { id: 'PCAP Analysis', icon: FileText, label: 'Offline PCAP Ingestion' }
          ].map(tab => {
            const isActive = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                onClick={() => {
                  setActiveTab(tab.id);
                  setIsSidebarOpen(false);
                }}
                className={`w-full flex items-center gap-3.5 px-4 py-3 rounded-xl text-xs font-mono tracking-wider transition-all duration-200 cursor-pointer ${
                  isActive 
                    ? 'bg-white/[0.06] text-cyan-300 border border-cyan-500/30 shadow-[0_0_20px_rgba(6,182,212,0.15)] font-bold' 
                    : 'text-slate-400 hover:text-slate-200 hover:bg-white/[0.02] border border-transparent'
                }`}
              >
                <tab.icon className={`w-4 h-4 ${isActive ? 'text-cyan-400' : 'text-slate-500'}`} />
                <span>{tab.label}</span>
              </button>
            );
          })}
        </div>

        {/* Sidebar Footer Metadata */}
        <div className="p-4 mx-4 mb-6 rounded-xl bg-white/[0.02] border border-white/[0.06] space-y-2 text-[10px] font-mono text-slate-400">
          <div className="flex items-center justify-between">
            <span className="text-slate-500 uppercase tracking-wider flex items-center gap-1.5">
              <Cpu className="w-3 h-3 text-cyan-400" /> SYSTEM
            </span>
            <span className="text-cyan-400 font-bold">ONLINE (AIRGAP)</span>
          </div>
          <div className="flex items-center justify-between">
            <span className="text-slate-500 uppercase tracking-wider flex items-center gap-1.5">
              <Terminal className="w-3 h-3 text-emerald-400" /> ENGINE
            </span>
            <span className="text-slate-300">SCAPY 2.6 FASTAPI</span>
          </div>
          <div className="pt-2 border-t border-white/[0.04] text-[9px] text-slate-500 text-center tracking-widest">
            RAKSHAK MIL-SOC v2.4.0
          </div>
        </div>
      </aside>

      {/* 3. UNIFIED TOP NAVIGATION BAR */}
      <header className="sticky top-0 z-30 h-16 w-full bg-black/40 backdrop-blur-xl border-b border-white/[0.07] px-4 sm:px-6 flex items-center justify-between shadow-2xl">
        
        {/* Left: Shield Toggle + Brand + Tagline */}
        <div className="flex items-center gap-3 sm:gap-4 min-w-0">
          {/* Glowing Shield Toggle Button */}
          <button
            onClick={() => setIsSidebarOpen(prev => !prev)}
            className="group relative p-2 rounded-lg bg-white/[0.03] border border-white/[0.08] hover:border-cyan-500/50 hover:bg-cyan-500/10 transition-all duration-200 cursor-pointer shadow-[0_0_15px_rgba(6,182,212,0.15)] flex items-center justify-center shrink-0"
            title={isSidebarOpen ? "Close Navigation Sidebar" : "Open Navigation Sidebar"}
            aria-label="Toggle Sidebar"
          >
            <ShieldCheck className="w-5 h-5 text-cyan-400 group-hover:text-cyan-300 drop-shadow-[0_0_8px_rgba(6,182,212,0.7)] transition-colors" />
            <span className="absolute -top-0.5 -right-0.5 w-2 h-2 rounded-full bg-cyan-400 animate-ping opacity-75"></span>
            <span className="absolute -top-0.5 -right-0.5 w-2 h-2 rounded-full bg-cyan-400"></span>
          </button>

          {/* Brand Title and Universal Tagline */}
          <div className="flex items-center gap-3 min-w-0">
            <span className="text-base sm:text-lg font-mono font-black tracking-[0.25em] text-white shrink-0">
              RAKSHAK
            </span>
            <span className="text-white/20 font-mono text-xs hidden sm:inline">/</span>
            <div className="flex flex-col min-w-0">
              <span className="text-[11px] font-mono tracking-[0.25em] text-cyan-300 font-bold uppercase truncate">
                SURAKSHA • VIGYAN • NIDHANA
              </span>
              <span className="text-[9px] font-mono tracking-wider text-cyan-400/70 uppercase hidden md:inline truncate">
                Sovereign Cryptographic Intelligence &amp; IPsec Forensics
              </span>
            </div>
          </div>

          {/* Active Profile Pill if Loaded */}
          {activeProfileName && (
            <div className="hidden lg:flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-cyan-500/10 border border-cyan-500/25 text-[10px] font-mono text-cyan-300 truncate max-w-[220px]">
              <FileText className="w-3 h-3 shrink-0" />
              <span className="truncate">{activeProfileName}</span>
            </div>
          )}
        </div>

        {/* Right: Unified Controls (Interface Chip, Stream Status, Compact Pill Button) */}
        <div className="flex items-center gap-3 sm:gap-4 shrink-0">
          
          {/* Live Capture Stream Indicator & Timer (when capturing) */}
          {isCapturing && (
            <div className="flex items-center gap-2">
              <div className="flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-cyan-500/10 border border-cyan-500/25 text-[10px] font-mono text-cyan-400">
                <span className="w-1.5 h-1.5 rounded-full bg-cyan-400 animate-ping"></span>
                <span className="font-bold tracking-wider hidden sm:inline">STREAM ACTIVE</span>
              </div>
              <div className="px-2.5 py-1 rounded-full bg-white/[0.03] border border-white/[0.08] text-[11px] font-mono text-slate-300">
                {formatDuration(duration)}
              </div>
            </div>
          )}

          {/* Dynamic Network Interface Selector Dropdown */}
          <div className="relative flex items-center gap-1.5 px-3 py-1 rounded-full bg-white/[0.04] border border-white/[0.12] hover:border-cyan-500/40 text-[11px] font-mono text-slate-200 transition-colors shadow-sm">
            {selectedInterface.toLowerCase().includes('wi-fi') || selectedInterface.toLowerCase().includes('wireless') ? (
              <Wifi className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
            ) : (
              <Network className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
            )}
            <span className="text-slate-400 text-[10px] uppercase font-bold tracking-wider hidden md:inline">IFACE:</span>
            <select
              value={selectedInterface}
              onChange={(e) => switchInterface(e.target.value)}
              className="bg-transparent text-cyan-300 font-semibold focus:outline-none cursor-pointer text-[11px] font-mono pr-2"
              title="Select network interface for live packet capture"
            >
              {availableInterfaces.length > 0 ? (
                availableInterfaces.map(iface => (
                  <option key={iface.name} value={iface.name} className="bg-slate-950 text-slate-200">
                    {iface.name} {iface.is_default ? '(Default)' : ''} {iface.ip ? `[${iface.ip}]` : ''}
                  </option>
                ))
              ) : (
                <option value={selectedInterface} className="bg-slate-950 text-slate-200">
                  {selectedInterface} (Active)
                </option>
              )}
            </select>
            <ChevronDown className="w-3 h-3 text-slate-400 pointer-events-none -ml-1" />
          </div>

          {/* Compact Glowing Pill Button for START / STOP Capture */}
          {isCapturing ? (
            <button
              onClick={stopLiveCapture}
              className="flex items-center gap-2 px-4 py-1.5 rounded-full bg-black/60 hover:bg-rose-950/40 text-rose-400 border border-rose-500/50 hover:border-rose-400 shadow-[0_0_15px_rgba(244,63,94,0.25)] text-xs font-mono font-semibold tracking-wider transition-all duration-200 cursor-pointer group"
              title="Halt packet sniffer thread"
            >
              <Square className="w-3 h-3 fill-rose-400 group-hover:scale-110 transition-transform shrink-0" />
              <span>STOP CAPTURE</span>
            </button>
          ) : (
            <button
              onClick={() => startLiveCapture()}
              className="flex items-center gap-2 px-4 py-1.5 rounded-full bg-black/60 hover:bg-cyan-950/40 text-cyan-400 border border-cyan-500/50 hover:border-cyan-400 shadow-[0_0_15px_rgba(6,182,212,0.25)] text-xs font-mono font-semibold tracking-wider transition-all duration-200 cursor-pointer group"
              title={`Spawn background Scapy sniffing thread on ${selectedInterface}`}
            >
              <Play className="w-3 h-3 fill-cyan-400 group-hover:scale-110 transition-transform shrink-0" />
              <span>START LIVE CAPTURE</span>
            </button>
          )}

          {/* Reset Action (Available if capture is stopped and data is present) */}
          {!isCapturing && (captureStats.packets > 0 || activeProfileName) && (
            <button
              onClick={handleResetToZero}
              className="p-1.5 rounded-full bg-white/[0.03] hover:bg-white/[0.08] border border-white/[0.08] text-slate-400 hover:text-slate-200 transition-colors cursor-pointer"
              title="Reset Telemetry to Zero"
            >
              <RotateCcw className="w-3.5 h-3.5" />
            </button>
          )}
        </div>
      </header>

      {/* 4. MAIN CONTENT SCROLL VIEW (z-10, transparent background) */}
      <main className="relative z-10 w-full p-4 sm:p-6 lg:p-8 min-h-[calc(100vh-4rem)]">
        {activeTab === 'Dashboard' && (
          <Phase1Dashboard 
            auditData={auditData} 
            setAuditData={setAuditData}
            liveCapture={liveCapture}
            onNavigateTab={(tab: string) => setActiveTab(tab)}
          />
        )}
        {activeTab === 'PCAP Analysis' && (
          <LandingWorkspace 
            auditData={auditData}
            onBeginInvestigation={handleInvestigation} 
            onNavigateTab={(tab: string) => setActiveTab(tab)}
          />
        )}
      </main>

    </div>
  );
}
