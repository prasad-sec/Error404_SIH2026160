import React, { useState } from 'react';
import { 
  Cpu, 
  Binary, 
  Activity, 
  Layers, 
  HelpCircle,
  PhoneCall,
  Globe,
  Radio,
  Sparkles
} from 'lucide-react';

export default function AiTrafficInferenceCard({ inferenceData }) {
  const [selectedTraffic, setSelectedTraffic] = useState(null);

  const getTrafficIcon = (label) => {
    if (label.includes('VoIP')) return <PhoneCall className="w-3.5 h-3.5 text-red-400" />;
    if (label.includes('HTTPS')) return <Globe className="w-3.5 h-3.5 text-sky-400" />;
    return <Radio className="w-3.5 h-3.5 text-slate-400" />;
  };

  const getBarColor = (label) => {
    if (label.includes('VoIP')) {
      return 'bg-gradient-to-r from-red-600 to-rose-400 shadow-[0_0_12px_rgba(239,68,68,0.5)]';
    }
    if (label.includes('HTTPS')) {
      return 'bg-gradient-to-r from-cyan-600 to-sky-400 shadow-[0_0_12px_rgba(56,189,248,0.5)]';
    }
    return 'bg-gradient-to-r from-slate-600 to-slate-400';
  };

  return (
    <div className="hud-card rounded-xl p-5 flex flex-col justify-between relative overflow-hidden transition-all duration-300 hover:border-slate-700 shadow-[0_4px_24px_rgba(0,0,0,0.4)]">
      {/* Background ambient lighting */}
      <div className="absolute top-0 right-0 w-36 h-36 bg-cyan-600/5 rounded-full blur-3xl pointer-events-none"></div>

      <div>
        {/* Header */}
        <div className="flex items-center justify-between border-b border-slate-800/80 pb-3 mb-3">
          <div className="flex items-center gap-2">
            <div className="p-1.5 rounded bg-emerald-950/60 border border-emerald-500/40 text-emerald-400">
              <Cpu className="w-4 h-4" />
            </div>
            <div>
              <h2 className="text-xs font-mono font-bold tracking-widest text-slate-300 uppercase">
                AI Traffic Inference
              </h2>
              <p className="text-[10px] font-mono text-cyan-400/90 font-medium">
                DEEP PACKET INSPECTION (INSIDE ESP)
              </p>
            </div>
          </div>
          <span className="flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-mono bg-emerald-950/70 border border-emerald-500/50 text-emerald-300 font-semibold">
            <Sparkles className="w-3 h-3 text-emerald-400" />
            98.4% CONF
          </span>
        </div>

        {/* Visual Multi-Segment Bar */}
        <div className="mb-4">
          <div className="flex justify-between text-[11px] font-mono text-slate-400 mb-1.5">
            <span>Encrypted ESP Payload Classification</span>
            <span className="text-cyan-400 font-semibold">Total: 421,890 Pkts</span>
          </div>
          <div className="h-3.5 w-full bg-slate-900 rounded-full overflow-hidden flex p-0.5 border border-slate-800 gap-1">
            <div 
              style={{ width: '74%' }} 
              className="h-full rounded-l-full bg-red-500 shadow-[0_0_8px_rgba(239,68,68,0.8)] transition-all duration-500" 
              title="74% VoIP (SIP/RTP)"
            />
            <div 
              style={{ width: '18%' }} 
              className="h-full bg-sky-400 shadow-[0_0_8px_rgba(56,189,248,0.8)] transition-all duration-500" 
              title="18% HTTPS Web Browsing"
            />
            <div 
              style={{ width: '8%' }} 
              className="h-full rounded-r-full bg-slate-500 transition-all duration-500" 
              title="8% Unknown / Control"
            />
          </div>
        </div>

        {/* Progress Bars List */}
        <div className="space-y-3.5">
          {inferenceData?.map((item, idx) => (
            <div 
              key={idx} 
              className="cursor-pointer group"
              onClick={() => setSelectedTraffic(selectedTraffic === idx ? null : idx)}
            >
              <div className="flex items-center justify-between text-xs font-mono mb-1">
                <div className="flex items-center gap-2">
                  {getTrafficIcon(item.label)}
                  <span className="text-slate-300 group-hover:text-white transition-colors font-medium">
                    {item.label}
                  </span>
                </div>
                <div className="flex items-center gap-2">
                  <span className="text-[10px] text-slate-500 font-mono hidden sm:inline">
                    {item.packets}
                  </span>
                  <span className={`font-bold font-mono ${
                    item.label.includes('VoIP') ? 'text-red-400' :
                    item.label.includes('HTTPS') ? 'text-sky-400' : 'text-slate-400'
                  }`}>
                    {item.percentage}%
                  </span>
                </div>
              </div>

              {/* Progress Track */}
              <div className="h-2 w-full bg-slate-900/90 rounded-full overflow-hidden border border-slate-800/80">
                <div
                  className={`h-full rounded-full transition-all duration-700 ease-out ${getBarColor(item.label)}`}
                  style={{ width: `${item.percentage}%` }}
                />
              </div>

              {/* Contextual Description Drawer on Click or Expand */}
              {selectedTraffic === idx && item.desc && (
                <div className="mt-2 p-2 rounded bg-slate-950 border border-slate-800 text-[10px] font-mono text-slate-400 animate-fadeIn">
                  {item.desc}
                </div>
              )}
            </div>
          ))}
        </div>

        {/* Tactical IAT / Packet Histogram preview */}
        <div className="mt-4 p-2 rounded bg-slate-950/80 border border-slate-800/70 flex items-center justify-between">
          <div className="flex items-center gap-1.5 text-[10px] font-mono text-slate-400">
            <Activity className="w-3.5 h-3.5 text-cyan-400" />
            <span>IAT Jitter Signature:</span>
          </div>
          <div className="flex items-end gap-1 h-4">
            <span className="w-1 h-2 bg-red-500/70 rounded-xs animate-pulse"></span>
            <span className="w-1 h-3.5 bg-red-500 rounded-xs"></span>
            <span className="w-1 h-4 bg-red-400 rounded-xs"></span>
            <span className="w-1 h-2.5 bg-red-500 rounded-xs"></span>
            <span className="w-1 h-1 bg-sky-400 rounded-xs"></span>
            <span className="w-1 h-3 bg-sky-400/80 rounded-xs"></span>
            <span className="w-1 h-1.5 bg-slate-500 rounded-xs"></span>
            <span className="w-1 h-3.5 bg-red-500 rounded-xs"></span>
          </div>
          <span className="text-[10px] font-mono text-red-400 font-bold">20.0ms Periodic</span>
        </div>
      </div>

      {/* Required Footnote */}
      <div className="mt-3 pt-2.5 border-t border-slate-800/80">
        <p className="text-[10px] font-mono text-slate-500 flex items-center justify-between">
          <span>Inference Method: ML Packet Length &amp; IAT Analysis</span>
          <span className="text-cyan-400/80">RF-XGB-v2.4</span>
        </p>
      </div>
    </div>
  );
}
