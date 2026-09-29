import React, { useState } from 'react';
import { 
  Activity, 
  List, 
  ShieldAlert, 
  Search, 
  Eye, 
  X,
  Radio
} from 'lucide-react';
import { 
  AreaChart, 
  Area, 
  XAxis, 
  YAxis, 
  CartesianGrid, 
  Tooltip, 
  ResponsiveContainer 
} from 'recharts';
import type { IPsecFlow, ThreatEvent, Severity } from '../../types';

const getSeverityColor = (severity: Severity) => {
  switch (severity) {
    case 'CRITICAL': return 'bg-[#ef4444] text-white';
    case 'HIGH': return 'bg-[#ef4444]/20 text-[#ef4444] border-[#ef4444]/30';
    case 'MEDIUM': return 'bg-[#f59e0b]/20 text-[#f59e0b] border-[#f59e0b]/30';
    case 'LOW': return 'bg-cyan-500/20 text-cyan-400 border-cyan-500/30';
    default: return 'bg-slate-500/20 text-slate-400 border-slate-500/30';
  }
};

const getStatusColor = (status: string) => {
  switch (status) {
    case 'secure': return 'text-[#10b981]';
    case 'warning': return 'text-[#f59e0b]';
    case 'critical': return 'text-[#ef4444]';
    default: return 'text-slate-400';
  }
};

export function NetworkActivityGraph({ 
  auditData, 
  timeseriesData,
  isCapturing = false
}: { 
  auditData?: any; 
  timeseriesData?: Array<{ time: string; pps: number }>;
  isCapturing?: boolean;
}) {
  const graphData = timeseriesData && timeseriesData.length > 0
    ? timeseriesData
    : (auditData?.timeseries && auditData.timeseries.length > 0)
    ? auditData.timeseries
    : [];

  return (
    <div className="bg-white/[0.02] backdrop-blur-xl border border-white/[0.07] shadow-2xl rounded-xl p-6 flex flex-col h-[340px]">
      <div className="flex items-center justify-between mb-4">
        <div className="flex items-center gap-2">
          <Activity className="w-5 h-5 text-cyan-400" />
          <h3 className="font-bold tracking-wide uppercase text-sm text-white font-mono">
            Network Activity (Packets/sec)
          </h3>
        </div>
        {graphData.length > 0 ? (
          <div className="text-[10px] font-mono text-cyan-400 flex items-center gap-1.5 px-2.5 py-0.5 rounded-full bg-cyan-500/10 border border-cyan-500/20">
            <span className="w-1.5 h-1.5 rounded-full bg-cyan-400 animate-pulse"></span>
            LIVE TELEMETRY
          </div>
        ) : isCapturing ? (
          <div className="text-[10px] font-mono text-cyan-400 flex items-center gap-1.5 px-2.5 py-0.5 rounded-full bg-cyan-500/10 border border-cyan-500/20 animate-pulse">
            <Radio className="w-3 h-3 text-cyan-400 animate-spin" />
            SCANNING
          </div>
        ) : null}
      </div>

      <div className="flex-1 w-full text-[10px] font-mono">
        {graphData.length > 0 ? (
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart data={graphData} margin={{ top: 10, right: 0, left: -20, bottom: 0 }}>
              <defs>
                <linearGradient id="colorPps" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#06b6d4" stopOpacity={0.35} />
                  <stop offset="95%" stopColor="#06b6d4" stopOpacity={0.0} />
                </linearGradient>
              </defs>
              <CartesianGrid strokeDasharray="3 3" stroke="rgba(255, 255, 255, 0.05)" vertical={false} />
              <XAxis dataKey="time" stroke="#64748b" tick={{ fill: '#64748b' }} axisLine={false} tickLine={false} />
              <YAxis stroke="#64748b" tick={{ fill: '#64748b' }} axisLine={false} tickLine={false} />
              <Tooltip 
                contentStyle={{ 
                  backgroundColor: 'rgba(10, 10, 10, 0.9)', 
                  backdropFilter: 'blur(16px)', 
                  borderColor: 'rgba(255, 255, 255, 0.1)', 
                  color: '#f3f4f6', 
                  borderRadius: '8px',
                  boxShadow: '0 10px 25px -5px rgba(0, 0, 0, 0.5)'
                }}
                itemStyle={{ color: '#06b6d4' }}
              />
              <Area 
                type="monotone" 
                dataKey="pps" 
                stroke="#06b6d4" 
                strokeWidth={2} 
                fillOpacity={1} 
                fill="url(#colorPps)" 
                isAnimationActive={false}
              />
            </AreaChart>
          </ResponsiveContainer>
        ) : isCapturing ? (
          <div className="h-full flex flex-col items-center justify-center text-slate-400 gap-2 border border-white/[0.05] rounded-xl bg-white/[0.01] relative overflow-hidden">
            <div className="relative flex items-center justify-center">
              <span className="w-3 h-3 rounded-full bg-cyan-400 animate-ping absolute"></span>
              <Activity className="w-6 h-6 text-cyan-400 relative z-10" />
            </div>
            <span className="text-xs uppercase tracking-widest font-mono text-cyan-300 font-bold mt-2 flex items-center gap-1.5">
              SCANNING INTERFACE...
              <span className="w-1.5 h-1.5 rounded-full bg-cyan-400 animate-pulse"></span>
            </span>
            <span className="text-[10px] uppercase tracking-wider font-mono text-slate-500">
              Awaiting IPsec Handshake or ESP Traffic Bursts
            </span>
          </div>
        ) : (
          <div className="h-full flex flex-col items-center justify-center text-slate-500 gap-2 border border-dashed border-white/[0.06] rounded-xl bg-white/[0.01]">
            <Activity className="w-7 h-7 text-slate-700" />
            <span className="text-xs uppercase tracking-widest font-mono">0 packets (Interface Idle)</span>
          </div>
        )}
      </div>
    </div>
  );
}

export function LiveThreatEvents({ 
  auditData, 
  threatsData,
  isCapturing = false
}: { 
  auditData?: any; 
  threatsData?: ThreatEvent[];
  isCapturing?: boolean;
}) {
  const threats = threatsData || auditData?.threats || [];

  return (
    <div className="bg-white/[0.02] backdrop-blur-xl border border-white/[0.07] shadow-2xl rounded-xl p-6 flex flex-col h-[340px]">
      <div className="flex items-center justify-between mb-4">
        <div className="flex items-center gap-2">
          <ShieldAlert className="w-5 h-5 text-slate-400" />
          <h3 className="font-bold tracking-wide uppercase text-sm text-white font-mono">Live Threat Events</h3>
        </div>
        <span className={`px-2.5 py-0.5 rounded-full border text-[10px] font-mono tracking-widest ${
          threats.length > 0 
            ? 'bg-rose-500/10 text-rose-400 border-rose-500/30 animate-pulse font-bold' 
            : 'bg-white/[0.03] text-slate-400 border-white/[0.08]'
        }`}>
          {threats.length} ACTIVE
        </span>
      </div>
      
      <div className="flex-1 overflow-y-auto pr-2 space-y-3 custom-scrollbar">
        {threats.length > 0 ? (
          threats.map(threat => (
            <div key={threat.id} className="p-3 bg-white/[0.02] border border-white/[0.06] rounded-xl flex flex-col gap-2 hover:border-white/[0.12] transition-colors">
              <div className="flex items-start justify-between gap-4">
                <div className="flex flex-col gap-1">
                  <span className={`self-start px-2 py-0.5 rounded-sm text-[9px] font-mono font-bold tracking-widest border ${getSeverityColor(threat.severity)}`}>
                    {threat.severity}
                  </span>
                  <span className="text-sm font-semibold text-slate-200">{threat.title}</span>
                </div>
                <span className="text-[10px] font-mono text-slate-500 whitespace-nowrap">
                  {new Date(threat.timestamp).toLocaleTimeString()}
                </span>
              </div>
              <div className="flex items-center justify-between text-xs font-mono text-slate-400 border-t border-white/[0.04] pt-2 mt-1">
                <span>Target Flow: <span className="text-slate-300">{threat.flowId}</span></span>
                <span className="text-[10px] text-slate-500">{threat.details?.reason || 'Cryptographic anomaly observed'}</span>
              </div>
            </div>
          ))
        ) : isCapturing ? (
          <div className="h-full flex flex-col items-center justify-center text-slate-400 gap-2 border border-white/[0.05] rounded-xl bg-white/[0.01] py-8">
            <ShieldAlert className="w-7 h-7 text-cyan-400/60 animate-pulse" />
            <span className="text-xs uppercase tracking-widest font-mono text-cyan-300 font-semibold flex items-center gap-1.5">
              ANOMALY DETECTOR ARMED
              <span className="w-1.5 h-1.5 rounded-full bg-cyan-400 animate-pulse"></span>
            </span>
            <span className="text-[10px] font-mono text-slate-500 text-center max-w-xs">
              Heuristic threat engine actively scanning for replay, downgrade &amp; Sweet32 vectors
            </span>
          </div>
        ) : (
          <div className="h-full flex flex-col items-center justify-center text-slate-500 gap-2 border border-dashed border-white/[0.06] rounded-xl bg-white/[0.01] py-8">
            <ShieldAlert className="w-7 h-7 text-slate-700" />
            <span className="text-xs uppercase tracking-widest font-mono">No Active Threat Anomalies Detected</span>
          </div>
        )}
      </div>
    </div>
  );
}

export function ActiveFlowsTable({ 
  auditData, 
  flowsData,
  isCapturing = false
}: { 
  auditData?: any; 
  flowsData?: IPsecFlow[];
  isCapturing?: boolean;
}) {
  const [selectedFlow, setSelectedFlow] = useState<IPsecFlow | null>(null);
  const [searchQuery, setSearchQuery] = useState('');
  
  const rawFlows = flowsData || auditData?.flows || [];
  const flows = rawFlows.filter((f: IPsecFlow) => 
    searchQuery === '' || 
    f.id.toLowerCase().includes(searchQuery.toLowerCase()) ||
    f.sourceIp.includes(searchQuery) ||
    f.destIp.includes(searchQuery) ||
    f.classification.toLowerCase().includes(searchQuery.toLowerCase())
  );

  return (
    <div className="bg-white/[0.02] backdrop-blur-xl border border-white/[0.07] shadow-2xl rounded-xl flex flex-col relative overflow-hidden">
      <div className="p-6 border-b border-white/[0.06] flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-2">
          <List className="w-5 h-5 text-cyan-400" />
          <h3 className="font-bold tracking-wide uppercase text-sm text-white font-mono">Active IPsec Flows</h3>
          <span className="text-xs font-mono text-slate-500 ml-2">({rawFlows.length} Total Sessions)</span>
        </div>
        <div className="flex items-center gap-2">
          <div className="relative">
            <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
            <input 
              type="text" 
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search flows..." 
              className="bg-white/[0.03] border border-white/[0.08] rounded-lg py-1.5 pl-9 pr-3 text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-500/50 w-48 transition-colors"
            />
          </div>
        </div>
      </div>

      <div className="overflow-x-auto">
        <table className="w-full text-left border-collapse">
          <thead>
            <tr className="bg-white/[0.015] text-[10px] font-mono tracking-widest text-slate-400 uppercase border-b border-white/[0.06]">
              <th className="px-6 py-3 font-medium">Flow ID</th>
              <th className="px-6 py-3 font-medium">Source</th>
              <th className="px-6 py-3 font-medium">Destination</th>
              <th className="px-6 py-3 font-medium">Proto</th>
              <th className="px-6 py-3 font-medium">SPI</th>
              <th className="px-6 py-3 font-medium">Classification</th>
              <th className="px-6 py-3 font-medium">Conf.</th>
              <th className="px-6 py-3 font-medium text-right">Action</th>
            </tr>
          </thead>
          <tbody className="text-xs font-mono text-slate-300">
            {flows.length > 0 ? (
              flows.map(flow => (
                <tr key={flow.id} className="border-b border-white/[0.04] hover:bg-white/[0.03] transition-colors">
                  <td className="px-6 py-4">
                    <div className="flex items-center gap-2">
                      <span className={`w-1.5 h-1.5 rounded-full ${getStatusColor(flow.status).replace('text-', 'bg-')}`}></span>
                      <span className="font-semibold text-white">{flow.id}</span>
                    </div>
                  </td>
                  <td className="px-6 py-4 text-slate-400">{flow.sourceIp}</td>
                  <td className="px-6 py-4 text-slate-400">{flow.destIp}</td>
                  <td className="px-6 py-4 text-cyan-400">{flow.protocol}</td>
                  <td className="px-6 py-4 text-slate-300">{flow.spi}</td>
                  <td className="px-6 py-4 text-slate-200 font-semibold">{flow.classification}</td>
                  <td className="px-6 py-4">
                    <div className="flex items-center gap-2">
                      <div className="w-12 h-1.5 bg-white/[0.05] rounded-full overflow-hidden">
                        <div className="h-full bg-cyan-400 shadow-[0_0_8px_rgba(6,182,212,0.8)]" style={{ width: `${flow.confidence}%` }}></div>
                      </div>
                      <span className="text-[10px] text-slate-400">{flow.confidence}%</span>
                    </div>
                  </td>
                  <td className="px-6 py-4 text-right">
                    <button 
                      onClick={() => setSelectedFlow(flow)}
                      className="p-1.5 rounded-lg bg-white/[0.03] hover:bg-cyan-500/20 text-slate-400 hover:text-cyan-300 border border-white/[0.06] hover:border-cyan-500/40 transition-colors inline-flex cursor-pointer"
                      title="Inspect Flow Metadata"
                    >
                      <Eye className="w-3.5 h-3.5" />
                    </button>
                  </td>
                </tr>
              ))
            ) : isCapturing ? (
              <tr>
                <td colSpan={8} className="px-6 py-12 text-center">
                  <div className="flex flex-col items-center justify-center gap-2">
                    <div className="flex items-center gap-2 text-cyan-400 text-xs font-mono font-bold tracking-widest uppercase">
                      <span className="w-2 h-2 rounded-full bg-cyan-400 animate-ping"></span>
                      SCANNING INTERFACE...
                    </div>
                    <div className="text-[11px] font-mono text-slate-500">
                      Awaiting IPsec Security Associations (IKEv2 / ESP Proto 50)
                    </div>
                  </div>
                </td>
              </tr>
            ) : (
              <tr>
                <td colSpan={8} className="px-6 py-8 text-center text-slate-500 font-mono text-xs">
                  {rawFlows.length === 0 ? "No active IPsec security associations captured yet. Start live capture or load a PCAP." : "No matching flows found."}
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {/* Sliding Detail Drawer */}
      <div className={`absolute top-0 right-0 bottom-0 w-80 bg-black/90 backdrop-blur-2xl border-l border-white/[0.08] shadow-2xl transition-transform duration-300 transform z-30 ${selectedFlow ? 'translate-x-0' : 'translate-x-full'}`}>
        {selectedFlow && (
          <div className="flex flex-col h-full">
            <div className="p-4 border-b border-white/[0.08] flex items-center justify-between bg-white/[0.02]">
              <h4 className="text-sm font-bold tracking-wide uppercase flex items-center gap-2 text-white font-mono">
                <span className={`w-2 h-2 rounded-full ${getStatusColor(selectedFlow.status).replace('text-', 'bg-')}`}></span>
                Flow {selectedFlow.id}
              </h4>
              <button 
                onClick={() => setSelectedFlow(null)} 
                className="p-1 rounded-lg text-slate-400 hover:text-white hover:bg-white/[0.05] transition-colors cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="p-6 flex-1 overflow-y-auto space-y-6 text-sm font-mono text-slate-300 custom-scrollbar">
              
              <div>
                <div className="text-[10px] text-slate-500 tracking-widest uppercase mb-1">Endpoints</div>
                <div className="bg-white/[0.02] p-3 rounded-xl border border-white/[0.06] space-y-2">
                  <div className="flex justify-between"><span className="text-slate-500">Source:</span> {selectedFlow.sourceIp}</div>
                  <div className="flex justify-between"><span className="text-slate-500">Dest:</span> {selectedFlow.destIp}</div>
                </div>
              </div>

              <div>
                <div className="text-[10px] text-slate-500 tracking-widest uppercase mb-1">IPsec Context</div>
                <div className="bg-white/[0.02] p-3 rounded-xl border border-white/[0.06] space-y-2">
                  <div className="flex justify-between"><span className="text-slate-500">Protocol:</span> {selectedFlow.protocol}</div>
                  <div className="flex justify-between"><span className="text-slate-500">SPI:</span> {selectedFlow.spi}</div>
                </div>
              </div>

              <div>
                <div className="text-[10px] text-slate-500 tracking-widest uppercase mb-1">Telemetry Metrics</div>
                <div className="bg-white/[0.02] p-3 rounded-xl border border-white/[0.06] space-y-2">
                  <div className="flex justify-between"><span className="text-slate-500">Packets:</span> {selectedFlow.packetCount.toLocaleString()}</div>
                  <div className="flex justify-between"><span className="text-slate-500">Volume:</span> {(selectedFlow.byteCount / 1024).toFixed(1)} KB</div>
                  <div className="flex justify-between"><span className="text-slate-500">Avg Pkt Size:</span> {selectedFlow.avgPacketSize} B</div>
                  <div className="flex justify-between"><span className="text-slate-500">Avg IAT:</span> {selectedFlow.avgIatMs} ms</div>
                  <div className="flex justify-between"><span className="text-slate-500">Burst Ratio:</span> {selectedFlow.burstRatio.toFixed(1)}</div>
                </div>
              </div>
              
              <div>
                <div className="text-[10px] text-slate-500 tracking-widest uppercase mb-1">AI Inference</div>
                <div className="bg-white/[0.02] p-3 rounded-xl border border-white/[0.06] flex items-center justify-between">
                  <span className="text-white font-sans font-semibold">{selectedFlow.classification}</span>
                  <span className="text-cyan-400 font-bold">{selectedFlow.confidence}%</span>
                </div>
              </div>

            </div>
          </div>
        )}
      </div>
    </div>
  );
}
