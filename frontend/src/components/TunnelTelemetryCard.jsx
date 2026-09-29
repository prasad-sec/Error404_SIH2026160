import React, { useState } from 'react';
import { 
  Network, 
  AlertTriangle, 
  ShieldX, 
  Radio, 
  ExternalLink,
  Lock,
  Unlock,
  KeyRound,
  Cpu,
  HelpCircle
} from 'lucide-react';

export default function TunnelTelemetryCard({ telemetry, gatewayLocal, gatewayRemote }) {
  const [activeTooltip, setActiveTooltip] = useState(null);

  const getStatusClasses = (status) => {
    switch (status) {
      case 'critical':
        return {
          pill: 'bg-red-950/70 border-red-500/80 text-red-300 shadow-[0_0_10px_rgba(239,68,68,0.3)]',
          value: 'text-red-400 font-bold',
          bullet: 'bg-red-500'
        };
      case 'warning':
        return {
          pill: 'bg-amber-950/70 border-amber-500/80 text-amber-300 shadow-[0_0_10px_rgba(245,158,11,0.25)]',
          value: 'text-amber-400 font-bold',
          bullet: 'bg-amber-500'
        };
      default:
        return {
          pill: 'bg-slate-800/80 border-slate-600 text-slate-300',
          value: 'text-slate-200',
          bullet: 'bg-slate-400'
        };
    }
  };

  return (
    <div className="hud-card rounded-xl p-5 flex flex-col justify-between relative overflow-hidden transition-all duration-300 hover:border-slate-700 shadow-[0_4px_24px_rgba(0,0,0,0.4)]">
      {/* Background ambient lighting */}
      <div className="absolute top-0 right-0 w-36 h-36 bg-amber-600/5 rounded-full blur-3xl pointer-events-none"></div>

      <div>
        {/* Header */}
        <div className="flex items-center justify-between border-b border-slate-800/80 pb-3 mb-3">
          <div className="flex items-center gap-2">
            <div className="p-1.5 rounded bg-cyan-950/60 border border-cyan-500/40 text-cyan-400">
              <Network className="w-4 h-4" />
            </div>
            <div>
              <h2 className="text-xs font-mono font-bold tracking-widest text-slate-300 uppercase">
                Tunnel Telemetry
              </h2>
              <p className="text-[10px] font-mono text-slate-500">
                ACTIVE PHASE 1 & 2 SA PROPOSALS
              </p>
            </div>
          </div>
          <span className="flex items-center gap-1.5 px-2 py-0.5 rounded text-[10px] font-mono bg-slate-900 border border-slate-700 text-cyan-400">
            <span className="w-1.5 h-1.5 rounded-full bg-cyan-400 animate-ping"></span>
            ESP (50)
          </span>
        </div>

        {/* Peer Endpoint bar */}
        <div className="mb-3 px-3 py-1.5 rounded bg-slate-950/80 border border-slate-800 flex items-center justify-between text-[11px] font-mono">
          <div className="flex items-center gap-1.5 text-slate-400">
            <span className="text-slate-500 text-[10px]">SRC:</span>
            <span className="text-slate-300 font-semibold">{gatewayLocal || "198.51.100.44"}</span>
          </div>
          <span className="text-amber-500 font-bold">⇄</span>
          <div className="flex items-center gap-1.5 text-slate-400">
            <span className="text-slate-500 text-[10px]">DST:</span>
            <span className="text-slate-300 font-semibold">{gatewayRemote || "203.0.113.89"}</span>
          </div>
        </div>

        {/* Structured List */}
        <div className="space-y-2">
          {telemetry?.map((item, idx) => {
            const style = getStatusClasses(item.status);
            return (
              <div 
                key={idx}
                className="group relative flex items-center justify-between p-2 rounded bg-slate-950/50 hover:bg-slate-900/80 border border-slate-800/80 hover:border-slate-700 transition-all"
                onMouseEnter={() => setActiveTooltip(idx)}
                onMouseLeave={() => setActiveTooltip(null)}
              >
                <div className="flex items-center gap-2">
                  <span className={`w-1.5 h-1.5 rounded-full ${style.bullet}`}></span>
                  <span className="text-xs font-mono text-slate-400">{item.label}</span>
                </div>

                <div className="flex items-center gap-2">
                  <span className={`text-xs font-mono ${style.value}`}>
                    {item.value}
                  </span>
                  {item.badge && (
                    <span className={`text-[10px] font-mono uppercase px-1.5 py-0.5 rounded border font-semibold tracking-wider ${style.pill}`}>
                      {item.badge}
                    </span>
                  )}
                </div>

                {/* Tactical Detail Tooltip */}
                {activeTooltip === idx && item.detail && (
                  <div className="absolute left-2 right-2 -bottom-9 z-30 p-1.5 bg-slate-900 border border-slate-700 rounded shadow-xl text-[10px] font-mono text-slate-300 flex items-center gap-1.5 pointer-events-none">
                    <AlertTriangle className="w-3 h-3 text-amber-400 shrink-0" />
                    <span className="truncate">{item.detail}</span>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </div>

      {/* Footer Info */}
      <div className="mt-3 pt-2.5 border-t border-slate-800/80 flex items-center justify-between text-[10px] font-mono text-slate-500">
        <span className="flex items-center gap-1 text-slate-400">
          <KeyRound className="w-3 h-3 text-cyan-400" />
          KEY EXCH: AGGRESSIVE MODE
        </span>
        <span className="text-red-400 font-semibold">
          ZERO-DAY LEAK RISK
        </span>
      </div>
    </div>
  );
}
