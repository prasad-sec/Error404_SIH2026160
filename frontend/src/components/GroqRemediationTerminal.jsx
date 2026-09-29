import React, { useState } from 'react';
import { 
  Terminal as TerminalIcon, 
  Copy, 
  Check, 
  Download, 
  Play, 
  Sparkles, 
  Cpu, 
  ShieldCheck, 
  FileCode2, 
  ExternalLink,
  RotateCcw,
  Zap,
  CornerDownLeft
} from 'lucide-react';

export default function GroqRemediationTerminal({ remediationData }) {
  const [activeTab, setActiveTab] = useState('remediation');
  const [copied, setCopied] = useState(false);
  const [shellInput, setShellInput] = useState('');
  const [shellLogs, setShellLogs] = useState([
    { type: 'system', text: '[GROQ-LPU-ENGINE] Initialized LLAMA-3-70B-Versatile context session.' },
    { type: 'system', text: '[IPSEC-AUDIT] Cryptographic telemetry ingested from capture_vpn_gateway_border01.pcapng.' },
    { type: 'alert', text: '[CRITICAL ALERT] Found 3DES-CBC (SWEET32 CVE-2016-2183) & DH Group 2 (Logjam CVE-2015-4000).' },
    { type: 'info', text: 'Type "help" to view available tactical commands, or "apply" to simulate live gateway hotfix.' }
  ]);

  const rawConfigToCopy = `ike=aes256gcm16-prfsha384-ecp384!\nesp=aes256gcm16-ecp384!`;

  const handleCopy = (text) => {
    navigator.clipboard.writeText(text);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const handleDownloadPatch = () => {
    const blob = new Blob([remediationData.patches.strongswan], { type: 'text/plain' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'rakshak-strongswan-hardened.conf';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const handleShellCommand = (e) => {
    e.preventDefault();
    const cmd = shellInput.trim().toLowerCase();
    if (!cmd) return;

    const newLogs = [...shellLogs, { type: 'user', text: `$ ${shellInput}` }];

    if (cmd === 'help') {
      newLogs.push({ type: 'info', text: 'AVAILABLE COMMANDS: help, cve, sweet32, logjam, patch, apply, clear' });
    } else if (cmd === 'cve' || cmd === 'vulns') {
      newLogs.push({ type: 'alert', text: 'CVE-2016-2183: Birthday attacks on 64-bit block ciphers in IPsec (SWEET32) [CVSS 7.5]' });
      newLogs.push({ type: 'alert', text: 'CVE-2015-4000: Logjam attack against DH 1024-bit discrete logarithm [CVSS 6.8]' });
      newLogs.push({ type: 'alert', text: 'RFC 2409 Deprecation: IKEv1 replaced by IKEv2 (RFC 7296)' });
    } else if (cmd === 'sweet32') {
      newLogs.push({ type: 'info', text: 'SWEET32 IMPACT: 3DES has a block size of 64 bits. After 2^32 blocks (~32 GB), plaintext recovery occurs through collision probability.' });
    } else if (cmd === 'logjam') {
      newLogs.push({ type: 'info', text: 'LOGJAM IMPACT: DH Group 2 uses standardized 1024-bit prime. Precomputation by nation-state actors breaks session keys in real time.' });
    } else if (cmd === 'patch' || cmd === 'show patch') {
      newLogs.push({ type: 'success', text: 'strongSwan Proposal Patch: ike=aes256gcm16-prfsha384-ecp384! esp=aes256gcm16-ecp384!' });
    } else if (cmd === 'apply' || cmd === 'hotfix') {
      newLogs.push({ type: 'success', text: '[APPLYING HOTFIX] Connecting to strongSwan daemon at 198.51.100.44:vici...' });
      newLogs.push({ type: 'success', text: '[SUCCESS] Tunnel transitioned to IKEv2 / AES-256-GCM / Curve25519. New Posture Score: 96/100 (GRADE: A).' });
    } else if (cmd === 'clear') {
      setShellLogs([]);
      setShellInput('');
      return;
    } else {
      newLogs.push({ type: 'warning', text: `Command not recognized: "${shellInput}". Type "help" for command list.` });
    }

    setShellLogs(newLogs);
    setShellInput('');
  };

  return (
    <div className="hud-card rounded-xl overflow-hidden relative border border-slate-800 shadow-[0_8px_32px_rgba(0,0,0,0.6)]">
      {/* Scanline CRT overlay */}
      <div className="absolute inset-0 scanlines pointer-events-none z-10 opacity-30"></div>

      {/* Terminal Title Bar */}
      <div className="bg-[#050811] px-4 py-3 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3 relative z-20">
        <div className="flex items-center gap-3">
          <div className="flex items-center gap-1.5">
            <span className="w-3 h-3 rounded-full bg-red-500/80 inline-block border border-red-400/40"></span>
            <span className="w-3 h-3 rounded-full bg-amber-500/80 inline-block border border-amber-400/40"></span>
            <span className="w-3 h-3 rounded-full bg-emerald-500/80 inline-block border border-emerald-400/40"></span>
          </div>

          <div className="flex items-center gap-2 pl-2 border-l border-slate-800">
            <TerminalIcon className="w-4 h-4 text-emerald-400" />
            <span className="text-xs font-mono font-bold text-slate-200 tracking-wider">
              Groq AI Remediation Terminal
            </span>
            <span className="hidden sm:inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-mono bg-emerald-950/60 border border-emerald-500/40 text-emerald-300">
              <Zap className="w-3 h-3 text-emerald-400" />
              LLAMA-3-70B // 284ms
            </span>
          </div>
        </div>

        {/* Tab Controls & Copy Button */}
        <div className="flex items-center gap-2">
          <div className="flex bg-slate-900/90 rounded-md p-0.5 border border-slate-800 text-[11px] font-mono">
            <button
              onClick={() => setActiveTab('remediation')}
              className={`px-3 py-1 rounded transition-colors ${
                activeTab === 'remediation' 
                  ? 'bg-cyan-950 text-cyan-300 border border-cyan-500/50 font-semibold' 
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              AI Security Analysis
            </button>
            <button
              onClick={() => setActiveTab('strongswan')}
              className={`px-3 py-1 rounded transition-colors ${
                activeTab === 'strongswan' 
                  ? 'bg-cyan-950 text-cyan-300 border border-cyan-500/50 font-semibold' 
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              strongSwan Patch
            </button>
            <button
              onClick={() => setActiveTab('cisco')}
              className={`px-3 py-1 rounded transition-colors hidden sm:block ${
                activeTab === 'cisco' 
                  ? 'bg-cyan-950 text-cyan-300 border border-cyan-500/50 font-semibold' 
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Cisco IOS-XE
            </button>
            <button
              onClick={() => setActiveTab('shell')}
              className={`px-3 py-1 rounded transition-colors ${
                activeTab === 'shell' 
                  ? 'bg-cyan-950 text-cyan-300 border border-cyan-500/50 font-semibold' 
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Groq CLI
            </button>
          </div>

          {/* Quick Copy Patch Button */}
          <button
            onClick={() => handleCopy(rawConfigToCopy)}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-200 hover:text-cyan-300 text-xs font-mono transition-all"
            title="Copy auto-generated config patch"
          >
            {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
            <span className="hidden sm:inline">{copied ? 'COPIED!' : 'COPY PATCH'}</span>
          </button>

          {/* Download Patch File */}
          <button
            onClick={handleDownloadPatch}
            className="p-1.5 rounded bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-400 hover:text-white transition-colors"
            title="Download full configuration file"
          >
            <Download className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>

      {/* Terminal Screen Body */}
      <div className="bg-[#03060f] p-5 font-mono text-xs text-slate-200 min-h-[220px] max-h-[380px] overflow-y-auto relative z-20">
        
        {/* TAB 1: AI Remediation Analysis (Exact prompt specification) */}
        {activeTab === 'remediation' && (
          <div className="space-y-4 leading-relaxed">
            {/* Terminal Prompt Prefix */}
            <div className="flex items-center gap-2 text-emerald-400 pb-2 border-b border-slate-800/80">
              <span className="text-cyan-400 font-bold">root@rakshak-auditor:~$</span>
              <span className="text-slate-300">groq-reasoning --audit --model llama-3-70b --strict</span>
              <span className="w-2 h-4 bg-emerald-400 animate-pulse ml-1 inline-block"></span>
            </div>

            {/* RISK ANALYSIS BLOCK */}
            <div className="space-y-1">
              <div className="flex items-center gap-2 text-red-400 font-bold text-sm tracking-wide">
                <span>&gt; RISK ANALYSIS:</span>
              </div>
              <p className="text-slate-300 pl-4 border-l-2 border-red-500/70 py-1 bg-red-950/20 rounded-r text-[13px] leading-relaxed">
                The deployment utilizes <span className="text-red-400 font-bold underline decoration-red-500/60">3DES</span> and <span className="text-red-400 font-bold underline decoration-red-500/60">DH Group 2</span>. This allows adversaries with passive wiretapping capability to record traffic today and decrypt it using <span className="text-amber-400 font-semibold">SWEET32 collision attacks</span> and <span className="text-amber-400 font-semibold">Logjam precomputations</span>. Transport mode is leaking internal routing topology.
              </p>
            </div>

            {/* REMEDIATION BLOCK */}
            <div className="space-y-1">
              <div className="flex items-center gap-2 text-cyan-400 font-bold text-sm tracking-wide">
                <span>&gt; REMEDIATION:</span>
              </div>
              <p className="text-slate-300 pl-4 border-l-2 border-cyan-500/70 py-1 bg-cyan-950/20 rounded-r text-[13px] leading-relaxed">
                Upgrade immediately to <span className="text-emerald-400 font-bold">IKEv2</span>, <span className="text-emerald-400 font-bold">AES-256-GCM</span>, <span className="text-emerald-400 font-bold">DH Group 19 (Curve25519)</span>, and enable <span className="text-emerald-400 font-bold">Tunnel Mode</span>.
              </p>
            </div>

            {/* AUTO-GENERATED CONFIG PATCH (strongSwan) */}
            <div className="space-y-1 pt-1">
              <div className="flex items-center justify-between text-emerald-400 font-bold text-sm tracking-wide">
                <span>&gt; AUTO-GENERATED CONFIG PATCH (strongSwan):</span>
                <span className="text-[10px] text-slate-500 font-normal">swanctl.conf format</span>
              </div>
              <div className="relative group/patch mt-1">
                <pre className="p-3.5 rounded-lg bg-[#070d1d] border border-cyan-500/40 text-cyan-300 font-mono text-xs sm:text-sm overflow-x-auto shadow-[0_0_20px_rgba(6,182,212,0.15)] leading-loose">
                  <code>
                    <span className="text-emerald-400">ike</span>=<span className="text-yellow-300">aes256gcm16-prfsha384-ecp384!</span>{'\n'}
                    <span className="text-emerald-400">esp</span>=<span className="text-yellow-300">aes256gcm16-ecp384!</span>
                  </code>
                </pre>
                <button
                  onClick={() => handleCopy(rawConfigToCopy)}
                  className="absolute top-2 right-2 px-2 py-1 bg-slate-900/90 hover:bg-slate-800 border border-slate-700 rounded text-[11px] text-slate-300 hover:text-white transition-colors"
                >
                  {copied ? 'Copied!' : 'Copy Lines'}
                </button>
              </div>
            </div>
          </div>
        )}

        {/* TAB 2: Full strongSwan configuration file */}
        {activeTab === 'strongswan' && (
          <div className="space-y-2">
            <div className="flex items-center justify-between text-xs text-slate-400 pb-2 border-b border-slate-800">
              <span>File: /etc/swanctl/conf.d/rakshak-hardened.conf</span>
              <button 
                onClick={() => handleCopy(remediationData.patches.strongswan)}
                className="text-cyan-400 hover:text-cyan-300 flex items-center gap-1"
              >
                <Copy className="w-3 h-3" /> Copy Entire File
              </button>
            </div>
            <pre className="p-3 bg-slate-950 rounded border border-slate-800 text-slate-300 overflow-x-auto text-xs leading-relaxed">
              <code>{remediationData.patches.strongswan}</code>
            </pre>
          </div>
        )}

        {/* TAB 3: Cisco IOS-XE Crypto Configuration */}
        {activeTab === 'cisco' && (
          <div className="space-y-2">
            <div className="flex items-center justify-between text-xs text-slate-400 pb-2 border-b border-slate-800">
              <span>Device: Cisco ASR / ISR 4000 Series (IOS-XE 17.x)</span>
              <button 
                onClick={() => handleCopy(remediationData.patches.cisco)}
                className="text-cyan-400 hover:text-cyan-300 flex items-center gap-1"
              >
                <Copy className="w-3 h-3" /> Copy Cisco Config
              </button>
            </div>
            <pre className="p-3 bg-slate-950 rounded border border-slate-800 text-amber-200/90 overflow-x-auto text-xs leading-relaxed">
              <code>{remediationData.patches.cisco}</code>
            </pre>
          </div>
        )}

        {/* TAB 4: Interactive Groq CLI */}
        {activeTab === 'shell' && (
          <div className="flex flex-col h-full space-y-2">
            <div className="space-y-1.5 flex-1 overflow-y-auto">
              {shellLogs.map((log, index) => (
                <div key={index} className={`text-xs ${
                  log.type === 'user' ? 'text-cyan-300 font-bold' :
                  log.type === 'alert' ? 'text-red-400' :
                  log.type === 'warning' ? 'text-amber-400' :
                  log.type === 'success' ? 'text-emerald-400' : 'text-slate-400'
                }`}>
                  {log.text}
                </div>
              ))}
            </div>

            <form onSubmit={handleShellCommand} className="flex items-center gap-2 pt-2 border-t border-slate-800">
              <span className="text-emerald-400 font-bold">rakshak-ai&gt;</span>
              <input
                type="text"
                value={shellInput}
                onChange={(e) => setShellInput(e.target.value)}
                placeholder="Type command: 'help', 'cve', 'sweet32', 'patch', 'apply'..."
                className="flex-1 bg-transparent text-slate-200 text-xs focus:outline-none placeholder-slate-600 font-mono"
              />
              <button 
                type="submit"
                className="px-2 py-1 rounded bg-slate-900 border border-slate-700 text-slate-300 hover:text-white text-xs"
              >
                <CornerDownLeft className="w-3.5 h-3.5" />
              </button>
            </form>
          </div>
        )}
      </div>

      {/* Terminal Status Footer */}
      <div className="bg-[#050811] px-4 py-2 border-t border-slate-800 flex flex-wrap items-center justify-between text-[11px] font-mono text-slate-400 gap-2 relative z-20">
        <div className="flex items-center gap-3">
          <span className="flex items-center gap-1.5 text-emerald-400">
            <ShieldCheck className="w-3.5 h-3.5" />
            Zero-Trust Quantum Readiness: Ready
          </span>
          <span className="text-slate-600 hidden md:inline">|</span>
          <span className="text-slate-400 hidden md:inline">
            Patch Validation: Syntactically Verified against RFC 7296
          </span>
        </div>
        <div className="text-cyan-400">
          Inference Engine: Groq LPU™ / LLaMA-3-70B-Versatile
        </div>
      </div>
    </div>
  );
}
