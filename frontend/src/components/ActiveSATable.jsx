import React, { useState } from 'react';
import { 
  Key, 
  Copy, 
  Check, 
  Search, 
  AlertTriangle, 
  Clock, 
  HardDrive, 
  ShieldAlert, 
  ExternalLink,
  ChevronDown,
  ChevronUp,
  Filter,
  Flame
} from 'lucide-react';

export default function ActiveSATable({ securityAssociations, onSelectSa }) {
  const [copiedKey, setCopiedKey] = useState(null);
  const [searchTerm, setSearchTerm] = useState('');
  const [expandedRow, setExpandedRow] = useState(null);

  const handleCopy = (text, keyId) => {
    navigator.clipboard.writeText(text);
    setCopiedKey(keyId);
    setTimeout(() => setCopiedKey(null), 1800);
  };

  const filteredSas = securityAssociations.filter(sa => 
    sa.spiIn.toLowerCase().includes(searchTerm.toLowerCase()) ||
    sa.spiOut.toLowerCase().includes(searchTerm.toLowerCase()) ||
    sa.rekeyInterval.toLowerCase().includes(searchTerm.toLowerCase()) ||
    sa.id.toLowerCase().includes(searchTerm.toLowerCase())
  );

  return (
    <div className="hud-card rounded-xl p-5 relative overflow-hidden transition-all duration-300 shadow-[0_4px_24px_rgba(0,0,0,0.4)]">
      {/* Background line accent */}
      <div className="absolute top-0 left-0 right-0 h-[2px] bg-gradient-to-r from-red-500/40 via-cyan-500/40 to-slate-700/20"></div>

      {/* Table Section Header */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between pb-4 mb-3 border-b border-slate-800 gap-3">
        <div className="flex items-center gap-2.5">
          <div className="p-2 rounded bg-cyan-950/60 border border-cyan-500/40 text-cyan-400">
            <Key className="w-4 h-4" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h2 className="text-sm font-mono font-bold tracking-widest text-slate-200 uppercase">
                Active Security Associations (SA)
              </h2>
              <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-red-950/80 border border-red-500/60 text-red-300 font-semibold animate-pulse">
                {securityAssociations.length} TUNNELS MONITORED
              </span>
            </div>
            <p className="text-[11px] font-mono text-slate-400">
              IPsec Phase 2 Inbound/Outbound Security Parameter Indexes &amp; Cryptographic Lifetimes
            </p>
          </div>
        </div>

        {/* Search & Actions */}
        <div className="flex items-center gap-2.5">
          <div className="relative">
            <Search className="w-3.5 h-3.5 absolute left-2.5 top-1/2 -translate-y-1/2 text-slate-500" />
            <input
              type="text"
              placeholder="Filter by SPI / Rekey..."
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              className="pl-8 pr-3 py-1.5 rounded bg-slate-950/90 border border-slate-700/80 text-xs font-mono text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500 w-48 sm:w-56"
            />
          </div>
        </div>
      </div>

      {/* Sleek Data Table */}
      <div className="overflow-x-auto">
        <table className="w-full text-left text-xs font-mono">
          <thead>
            <tr className="border-b border-slate-800/90 bg-slate-950/60 text-slate-400 uppercase text-[11px] tracking-wider">
              <th className="py-2.5 px-3">Session / Protocol</th>
              <th className="py-2.5 px-3">SPI In</th>
              <th className="py-2.5 px-3">SPI Out</th>
              <th className="py-2.5 px-3">Bytes Transferred</th>
              <th className="py-2.5 px-3">Rekey Interval</th>
              <th className="py-2.5 px-3">State</th>
              <th className="py-2.5 px-3 text-right">Inspection</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/60">
            {filteredSas.map((sa) => {
              const isExpanded = expandedRow === sa.id;
              const isRekeyCritical = sa.rekeyInterval.toLowerCase().includes('insecure') || sa.rekeyInterval.toLowerCase().includes('critical');

              return (
                <React.Fragment key={sa.id}>
                  <tr className="hover:bg-slate-900/60 transition-colors group">
                    {/* Session / Protocol */}
                    <td className="py-3 px-3">
                      <div className="flex items-center gap-2">
                        <span className="font-bold text-slate-200">{sa.id}</span>
                        <span className="px-1.5 py-0.5 rounded text-[10px] bg-slate-800 text-cyan-300 border border-slate-700">
                          {sa.protocol}
                        </span>
                      </div>
                      <div className="text-[10px] text-slate-500 mt-0.5">
                        {sa.tunnelIp}
                      </div>
                    </td>

                    {/* SPI In */}
                    <td className="py-3 px-3">
                      <div className="flex items-center gap-1.5">
                        <span className="font-mono text-cyan-400 font-semibold bg-cyan-950/40 px-2 py-0.5 rounded border border-cyan-500/30">
                          {sa.spiIn}
                        </span>
                        <button
                          onClick={() => handleCopy(sa.spiIn, `in-${sa.id}`)}
                          className="opacity-0 group-hover:opacity-100 text-slate-400 hover:text-cyan-300 transition-opacity p-1"
                          title="Copy SPI In"
                        >
                          {copiedKey === `in-${sa.id}` ? (
                            <Check className="w-3.5 h-3.5 text-emerald-400" />
                          ) : (
                            <Copy className="w-3.5 h-3.5" />
                          )}
                        </button>
                      </div>
                    </td>

                    {/* SPI Out */}
                    <td className="py-3 px-3">
                      <div className="flex items-center gap-1.5">
                        <span className="font-mono text-slate-300 font-semibold bg-slate-900 px-2 py-0.5 rounded border border-slate-800">
                          {sa.spiOut}
                        </span>
                        <button
                          onClick={() => handleCopy(sa.spiOut, `out-${sa.id}`)}
                          className="opacity-0 group-hover:opacity-100 text-slate-400 hover:text-cyan-300 transition-opacity p-1"
                          title="Copy SPI Out"
                        >
                          {copiedKey === `out-${sa.id}` ? (
                            <Check className="w-3.5 h-3.5 text-emerald-400" />
                          ) : (
                            <Copy className="w-3.5 h-3.5" />
                          )}
                        </button>
                      </div>
                    </td>

                    {/* Bytes Transferred */}
                    <td className="py-3 px-3">
                      <div className="flex items-center gap-2">
                        <HardDrive className="w-3.5 h-3.5 text-slate-500 shrink-0" />
                        <div>
                          <span className="text-slate-200 font-semibold">{sa.bytesTransferred}</span>
                          <div className="w-24 h-1.5 bg-slate-800 rounded-full mt-1 overflow-hidden">
                            <div 
                              className={`h-full rounded-full ${
                                sa.bytesTransferred.includes('1.4 GB') ? 'bg-amber-500 w-[93%]' : 'bg-cyan-500 w-[65%]'
                              }`}
                            />
                          </div>
                        </div>
                      </div>
                    </td>

                    {/* Rekey Interval */}
                    <td className="py-3 px-3">
                      <div className="flex items-center gap-1.5">
                        <Clock className={`w-3.5 h-3.5 ${isRekeyCritical ? 'text-red-400 animate-pulse' : 'text-amber-400'}`} />
                        <span className={`px-2 py-0.5 rounded text-[11px] font-semibold border ${
                          isRekeyCritical 
                            ? 'bg-red-950/70 border-red-500/70 text-red-300 shadow-[0_0_8px_rgba(239,68,68,0.25)]' 
                            : 'bg-amber-950/70 border-amber-500/70 text-amber-300'
                        }`}>
                          {sa.rekeyInterval}
                        </span>
                      </div>
                      <div className="text-[10px] text-slate-500 mt-0.5">
                        Exp: {sa.lifetimeRemaining}
                      </div>
                    </td>

                    {/* State */}
                    <td className="py-3 px-3">
                      <span className={`px-2 py-0.5 rounded text-[10px] font-bold tracking-wider uppercase border ${
                        sa.state === 'DEGRADED' || sa.state === 'CRITICAL' || sa.state === 'EXPOSED'
                          ? 'bg-red-950/80 border-red-500/60 text-red-400'
                          : 'bg-amber-950/80 border-amber-500/60 text-amber-300'
                      }`}>
                        {sa.state}
                      </span>
                    </td>

                    {/* Action / Inspect */}
                    <td className="py-3 px-3 text-right">
                      <button
                        onClick={() => setExpandedRow(isExpanded ? null : sa.id)}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-300 hover:text-cyan-300 text-xs transition-colors"
                      >
                        <span>{isExpanded ? 'Hide' : 'Inspect'}</span>
                        {isExpanded ? <ChevronUp className="w-3 h-3" /> : <ChevronDown className="w-3 h-3" />}
                      </button>
                    </td>
                  </tr>

                  {/* Expanded Row Detail Drawer */}
                  {isExpanded && (
                    <tr className="bg-slate-950/90 border-b border-slate-800">
                      <td colSpan={7} className="p-4">
                        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs font-mono">
                          <div className="p-3 rounded bg-slate-900/80 border border-slate-800">
                            <span className="text-red-400 font-bold flex items-center gap-1.5 mb-1">
                              <AlertTriangle className="w-3.5 h-3.5" />
                              Cryptographic Risk Trigger:
                            </span>
                            <p className="text-slate-300 text-[11px] leading-relaxed">
                              {sa.vulnTrigger}
                            </p>
                          </div>

                          <div className="p-3 rounded bg-slate-900/80 border border-slate-800">
                            <span className="text-cyan-400 font-bold flex items-center gap-1.5 mb-1">
                              <ShieldAlert className="w-3.5 h-3.5" />
                              Tunnel Policy:
                            </span>
                            <p className="text-slate-300 text-[11px] leading-relaxed">
                              ESP-3DES-CBC / HMAC-MD5-96 / No-PFS / Anti-Replay: 64 pkts
                            </p>
                          </div>

                          <div className="p-3 rounded bg-slate-900/80 border border-slate-800 flex flex-col justify-between">
                            <span className="text-slate-400 font-bold mb-1">
                              Recommended Mitigation:
                            </span>
                            <div className="flex items-center justify-between">
                              <span className="text-emerald-400 font-semibold text-[11px]">
                                Force SA Invalidation &amp; Rekey
                              </span>
                              <button 
                                onClick={() => alert(`Simulated Rekey Triggered for SA ${sa.id} (${sa.spiIn})`)}
                                className="px-2 py-1 rounded bg-red-900/80 hover:bg-red-800 text-red-200 text-[10px] font-bold border border-red-600 transition-colors"
                              >
                                KILL SA
                              </button>
                            </div>
                          </div>
                        </div>
                      </td>
                    </tr>
                  )}
                </React.Fragment>
              );
            })}
          </tbody>
        </table>
      </div>

      {/* Table Footer */}
      <div className="mt-3 pt-2.5 border-t border-slate-800 flex flex-wrap items-center justify-between text-[11px] font-mono text-slate-400 gap-2">
        <div className="flex items-center gap-2">
          <span className="w-2 h-2 rounded-full bg-red-500 animate-ping"></span>
          <span>Replay Window Exposure: Vulnerable to sequence rollover under 100Mbps continuous throughput</span>
        </div>
        <div className="text-slate-500">
          RFC 4301 / RFC 4303 IPsec Protocol Analyzer
        </div>
      </div>
    </div>
  );
}
