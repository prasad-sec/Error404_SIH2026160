import React, { useState } from 'react';
import { 
  ShieldAlert, 
  AlertTriangle, 
  XCircle, 
  CheckCircle2, 
  ChevronDown, 
  ChevronUp,
  Info,
  Flame,
  Award
} from 'lucide-react';

export default function PostureScoreCard({ posture }) {
  const [showDetails, setShowDetails] = useState(false);
  const score = posture?.score ?? 38;
  const maxScore = posture?.maxScore ?? 100;
  
  // Calculate SVG circular arc values
  const radius = 68;
  const strokeWidth = 10;
  const normalizedRadius = radius - strokeWidth * 0.5;
  const circumference = normalizedRadius * 2 * Math.PI;
  const strokeDashoffset = circumference - (score / maxScore) * circumference;

  return (
    <div className="hud-card hud-card-red rounded-xl p-5 flex flex-col justify-between relative overflow-hidden transition-all duration-300 hover:border-red-500/60 shadow-[0_4px_24px_rgba(239,68,68,0.12)]">
      {/* Background radial glow */}
      <div className="absolute -top-16 -left-16 w-48 h-48 bg-red-600/10 rounded-full blur-3xl pointer-events-none"></div>

      {/* Card Header */}
      <div className="flex items-center justify-between border-b border-slate-800/80 pb-3 mb-4">
        <div className="flex items-center gap-2">
          <div className="p-1.5 rounded bg-red-950/60 border border-red-500/40 text-red-400">
            <ShieldAlert className="w-4 h-4" />
          </div>
          <div>
            <h2 className="text-xs font-mono font-bold tracking-widest text-slate-300 uppercase">
              Cryptographic Posture Score
            </h2>
            <p className="text-[10px] font-mono text-slate-500">
              AUDIT PROTOCOL: NIST SP 800-77r1 / CNSA 2.0
            </p>
          </div>
        </div>
        <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-red-950 border border-red-500/70 text-red-400 animate-pulse">
          FAIL
        </span>
      </div>

      {/* Main Gauge & Score Display */}
      <div className="flex flex-col items-center justify-center my-2 relative">
        <div className="relative w-44 h-44 flex items-center justify-center">
          {/* Circular SVG Gauge */}
          <svg
            height={radius * 2}
            width={radius * 2}
            className="transform -rotate-90 filter drop-shadow-[0_0_12px_rgba(239,68,68,0.6)]"
          >
            {/* Background Track */}
            <circle
              stroke="rgba(30, 41, 59, 0.7)"
              fill="transparent"
              strokeWidth={strokeWidth}
              strokeDasharray="4 4"
              r={normalizedRadius}
              cx={radius}
              cy={radius}
            />
            {/* Value Arc (Bright Red) */}
            <circle
              stroke="#ef4444"
              fill="transparent"
              strokeWidth={strokeWidth}
              strokeDasharray={`${circumference} ${circumference}`}
              style={{ strokeDashoffset, transition: 'stroke-dashoffset 1s ease-in-out' }}
              strokeLinecap="round"
              r={normalizedRadius}
              cx={radius}
              cy={radius}
            />
          </svg>

          {/* Inner Content */}
          <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
            <span className="text-[11px] font-mono text-slate-400 tracking-wider uppercase mb-0.5">
              POSTURE INDEX
            </span>
            <div className="flex items-baseline justify-center">
              <span className="text-4xl sm:text-5xl font-black font-tactical text-red-500 text-glow-red tracking-tight">
                {score}
              </span>
              <span className="text-base font-mono font-medium text-slate-500 ml-1">
                /{maxScore}
              </span>
            </div>
            <span className="text-[10px] font-mono text-red-400/90 tracking-widest mt-0.5">
              DEGRADED SECURITY
            </span>
          </div>
        </div>

        {/* Grade Banner */}
        <div className="mt-2 text-center">
          <div className="inline-flex items-center gap-2 px-3 py-1 rounded-md bg-red-950/80 border border-red-500/80 shadow-[0_0_15px_rgba(239,68,68,0.3)]">
            <Flame className="w-3.5 h-3.5 text-red-400 animate-pulse" />
            <span className="text-xs sm:text-sm font-black font-mono tracking-wider text-red-400 uppercase">
              {posture?.grade || "GRADE: F (CRITICAL)"}
            </span>
          </div>
          <p className="text-[11px] text-slate-400 font-mono mt-1.5">
            Cryptographic suite vulnerable to direct eavesdropping & decryption
          </p>
        </div>
      </div>

      {/* Badges Row */}
      <div className="grid grid-cols-3 gap-2 mt-4 pt-3 border-t border-slate-800/80">
        <div className="px-2 py-2 rounded bg-red-950/40 border border-red-500/40 text-center">
          <div className="text-[10px] font-mono text-slate-400 uppercase leading-none">CRITICAL</div>
          <div className="text-xs font-mono font-bold text-red-400 mt-1 flex items-center justify-center gap-1">
            <AlertTriangle className="w-3 h-3 text-red-400" />
            {posture?.criticalCount ?? 3} Critical Vulns
          </div>
        </div>

        <div className="px-2 py-2 rounded bg-amber-950/40 border border-amber-500/40 text-center">
          <div className="text-[10px] font-mono text-slate-400 uppercase leading-none">HIGH RISK</div>
          <div className="text-xs font-mono font-bold text-amber-400 mt-1 flex items-center justify-center gap-1">
            <AlertTriangle className="w-3 h-3 text-amber-400" />
            {posture?.highCount ?? 2} High Vulns
          </div>
        </div>

        <div className="px-2 py-2 rounded bg-red-950/50 border border-red-500/60 text-center">
          <div className="text-[10px] font-mono text-slate-400 uppercase leading-none">COMPLIANCE</div>
          <div className="text-xs font-mono font-bold text-red-400 mt-1 flex items-center justify-center gap-1">
            <XCircle className="w-3 h-3 text-red-400" />
            {posture?.complianceStatus ?? "FAIL"}
          </div>
        </div>
      </div>

      {/* Expandable Deduction Breakdown */}
      <div className="mt-3">
        <button
          onClick={() => setShowDetails(!showDetails)}
          className="w-full flex items-center justify-between px-2.5 py-1.5 rounded bg-slate-900/80 hover:bg-slate-800 border border-slate-800 text-[11px] font-mono text-slate-300 transition-colors"
        >
          <span className="flex items-center gap-1.5 text-cyan-400">
            <Info className="w-3.5 h-3.5" />
            Penalty & Score Deductions Breakdown
          </span>
          {showDetails ? <ChevronUp className="w-3.5 h-3.5 text-slate-400" /> : <ChevronDown className="w-3.5 h-3.5 text-slate-400" />}
        </button>

        {showDetails && (
          <div className="mt-2 p-2.5 rounded bg-slate-950/90 border border-slate-800 text-[11px] font-mono space-y-1.5 max-h-36 overflow-y-auto">
            {posture?.deductions?.map((d, idx) => (
              <div key={idx} className="flex items-center justify-between text-slate-300">
                <span className="truncate pr-2 text-slate-400">• {d.reason}</span>
                <span className="font-bold text-red-400 shrink-0">{d.penalty} pts</span>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
