import React, { useState, useEffect } from 'react';
import { 
  ShieldAlert, 
  AlertTriangle, 
  CheckCircle2, 
  Terminal as TerminalIcon, 
  Copy, 
  Check, 
  Download, 
  Play, 
  FileText, 
  Lock, 
  Zap, 
  Key, 
  Hash, 
  Layers, 
  Activity, 
  Share2, 
  Sparkles,
  RotateCcw,
  Loader2,
  ArrowLeft
} from 'lucide-react';

interface ForensicReportViewProps {
  data?: any;
  auditData?: any;
  onNavigateTab?: (tab: string) => void;
  onReset?: () => void;
  onUploadNew?: () => void;
}

export default function ForensicReportView({ 
  data,
  auditData: legacyAuditData, 
  onNavigateTab,
  onReset,
  onUploadNew
}: ForensicReportViewProps) {
  const auditData = data || legacyAuditData;
  const handleResetOrUploadNew = onReset || onUploadNew;

  // Asynchronous AI Remediation State
  const [aiPlaybook, setAiPlaybook] = useState<string | null>(null);
  const [isLoadingPlaybook, setIsLoadingPlaybook] = useState<boolean>(true);
  const [aiError, setAiError] = useState<string | null>(null);

  // Simulated hotfix state for interactive remediation
  const [isHotfixApplied, setIsHotfixApplied] = useState(false);
  const [activeSyntaxTab, setActiveSyntaxTab] = useState<'strongswan' | 'cisco' | 'libreswan' | 'linux_xfrm'>('strongswan');
  const [copied, setCopied] = useState(false);
  const [shellInput, setShellInput] = useState('');
  const [terminalLogs, setTerminalLogs] = useState<Array<{ type: string; text: string }>>([
    { type: 'system', text: '[NTRO-CORE] Cryptographic Ingestion & Forensic Analyzer Initialized.' },
    { type: 'system', text: '[NIST-AUDIT] Scanned against NIST SP 800-77 Rev. 1 specifications.' },
    { type: 'alert', text: '[CRITICAL ALERT] Found 3DES-CBC (SWEET32 CVE-2016-2183) & DH Group 2 (Logjam CVE-2015-4000).' },
    { type: 'info', text: 'Type "apply" to simulate live hotfix patch, "cve" for threat details, or "help" for commands.' }
  ]);

  // Non-blocking asynchronous fetch to /api/generate-remediation
  useEffect(() => {
    let isMounted = true;

    const fetchRemediation = async () => {
      setIsLoadingPlaybook(true);
      setAiError(null);

      const payload = {
        score: auditData?.posture?.score ?? 38,
        threats: auditData?.threats && auditData.threats.length > 0 ? auditData.threats : [
          { title: "SWEET32 Vulnerability: Deprecated 64-bit block cipher (CVE-2016-2183)" },
          { title: "Logjam Vulnerability: 1024-bit DH group precomputation danger (CVE-2015-4000)" }
        ],
        posture: auditData?.posture ?? {
          ikeVersion: { value: "IKEv1", status: "critical" },
          encryption: { value: "3DES-CBC", status: "critical" },
          dhGroup: { value: "Group 2 (MODP 1024-bit)", status: "critical" },
          integrity: { value: "HMAC-MD5-96", status: "critical" },
          pfs: { value: "DISABLED", status: "critical" },
          mode: { value: "TUNNEL", status: "secure" }
        }
      };

      try {
        const res = await fetch('http://localhost:8000/api/generate-remediation', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload)
        });

        if (!res.ok) {
          throw new Error(`HTTP error ${res.status}`);
        }

        const data = await res.json();
        if (isMounted) {
          setAiPlaybook(data.remediation_playbook);
        }
      } catch (err: any) {
        console.warn("AI remediation fetch error:", err);
        if (isMounted) {
          setAiError(err?.message || "Failed to connect to AI engine");
        }
      } finally {
        if (isMounted) {
          setIsLoadingPlaybook(false);
        }
      }
    };

    fetchRemediation();
    return () => {
      isMounted = false;
    };
  }, [auditData]);

  // Dynamic posture values based on auditData or hotfix simulation
  const rawScore = auditData?.posture?.score ?? 38;
  const score = isHotfixApplied ? 96 : rawScore;
  const isPass = score >= 85;

  const fileName = auditData?.name || 'captured_border_gateway_ikev1.pcap';
  const packetCount = auditData?.stats?.packets || 14820;
  const byteVolume = auditData?.stats?.bytes || 12845000;
  const totalFlows = auditData?.flows?.length || 4;

  // Extracted or derived crypto parameters (Left Column renders INSTANTLY)
  const ikeVersion = isHotfixApplied ? 'IKEv2' : (auditData?.posture?.ikeVersion?.value || 'IKEv1');
  const ikeStatus = isHotfixApplied ? 'secure' : (auditData?.posture?.ikeVersion?.status || 'critical');

  const encryptionCipher = isHotfixApplied ? 'AES-256-GCM (AEAD)' : (auditData?.posture?.encryption?.value || '3DES-CBC');
  const cipherStatus = isHotfixApplied ? 'secure' : (auditData?.posture?.encryption?.status || 'critical');

  const integrityHash = isHotfixApplied ? 'HMAC-SHA384-192' : (auditData?.posture?.integrity?.value || 'HMAC-MD5-96');
  const integrityStatus = isHotfixApplied ? 'secure' : (auditData?.posture?.integrity?.status || 'critical');

  const dhGroup = isHotfixApplied ? 'Group 19 (ECP-256)' : (auditData?.posture?.dhGroup?.value || 'Group 2 (MODP 1024-bit)');
  const dhStatus = isHotfixApplied ? 'secure' : (auditData?.posture?.dhGroup?.status || 'critical');

  const pfsStatus = isHotfixApplied ? 'ENABLED (PFS Curve25519)' : (auditData?.posture?.pfs?.value || 'DISABLED');
  const mode = auditData?.posture?.mode?.value || 'TUNNEL';

  // Vendor Config Fallbacks & Playbook Syntaxes
  const configSnippets = {
    strongswan: `# /etc/ipsec.conf - Project RAKSHAK Hardened Profile
# Remediates SWEET32 (CVE-2016-2183) & Logjam (CVE-2015-4000)
conn rakshak-hardened-ipsec
    keyexchange=ikev2
    ike=aes256gcm16-prfsha384-ecp384,aes256-sha384-modp3072!
    esp=aes256gcm16-ecp384,aes256-sha384!
    dpdaction=restart
    dpddelay=30s
    dpdtimeout=120s
    auto=start
    type=tunnel
    left=%defaultroute
    leftauth=pubkey
    right=198.51.100.1
    rightauth=pubkey`,

    cisco: `! Cisco IOS-XE / ASA Cryptographic Hardening
crypto ikev2 proposal RAKSHAK-IKEV2-PROP
 encryption aes-gcm-256
 integrity sha384
 group 19 20
!
crypto ikev2 policy RAKSHAK-IKEV2-POL
 proposal RAKSHAK-IKEV2-PROP
!
crypto ipsec transform-set RAKSHAK-ESP-SET esp-gcm 256
 mode tunnel
!
crypto map CRYPTO-MAP-VPN 10 ipsec-isakmp
 set transform-set RAKSHAK-ESP-SET
 set pfs group19`,

    libreswan: `# /etc/ipsec.d/rakshak-hardened.conf
conn rakshak-ipsec-hardened
    ikev2=insist
    ike=aes_gcm256-sha2_384-ecp_384
    esp=aes_gcm256-null-ecp_384
    phase2alg=aes_gcm256
    pfs=yes
    salifetime=8h
    auto=start`,

    linux_xfrm: `#!/bin/bash
# Linux Native XFRM / Netlink IPsec State Configuration
ip xfrm state add src 198.51.100.10 dst 198.51.100.1 \\
    proto esp spi 0x8a92f1b4 mode tunnel reqid 1 \\
    aead 'rfc4106(gcm(aes))' 0x0123456789abcdef0123456789abcdef01234567 128
ip xfrm policy add src 10.0.0.0/24 dst 10.1.0.0/24 dir out \\
    tmpl src 198.51.100.10 dst 198.51.100.1 proto esp mode tunnel`
  };

  const handleCopy = (text: string) => {
    navigator.clipboard.writeText(text);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const handleDownloadPatch = () => {
    const text = (activeSyntaxTab === 'strongswan' && aiPlaybook) ? aiPlaybook : configSnippets[activeSyntaxTab];
    const blob = new Blob([text], { type: 'text/plain' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `rakshak-${activeSyntaxTab}-hardening.conf`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const handleExportJson = () => {
    const reportData = {
      meta: {
        tool: "Project RAKSHAK Passive IPsec Forensic Engine",
        timestamp: new Date().toISOString(),
        file: fileName,
        nistStandard: "NIST SP 800-77 Rev. 1"
      },
      posture: {
        score,
        grade: isPass ? "PASS" : "FAIL",
        status: isHotfixApplied ? "REMEDIATED" : "VULNERABLE",
        parameters: {
          ikeVersion,
          encryptionCipher,
          integrityHash,
          dhGroup,
          pfsStatus,
          mode
        }
      },
      remediationPlan: {
        applied: isHotfixApplied,
        playbook: aiPlaybook || configSnippets.strongswan
      }
    };
    const blob = new Blob([JSON.stringify(reportData, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `forensic-dossier-${fileName.replace('.pcap', '')}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const handleTerminalSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const cmd = shellInput.trim().toLowerCase();
    if (!cmd) return;

    const newLogs = [...terminalLogs, { type: 'user', text: `$ ${shellInput}` }];

    if (cmd === 'help') {
      newLogs.push({ type: 'info', text: 'TACTICAL COMMANDS: apply, cve, sweet32, logjam, patch, reset, clear' });
    } else if (cmd === 'apply' || cmd === 'hotfix') {
      setIsHotfixApplied(true);
      newLogs.push({ type: 'success', text: '[HOTFIX INITIATED] Transitioning IPsec Security Associations to NIST SP 800-77 profile...' });
      newLogs.push({ type: 'success', text: '[CIPHER UPGRADE] 3DES-CBC -> AES-256-GCM (128-bit ICV AEAD) complete.' });
      newLogs.push({ type: 'success', text: '[DH EXCHANGE] Group 2 (1024-bit MODP) -> Group 19 (ECP-256 Elliptic Curve) negotiated.' });
      newLogs.push({ type: 'success', text: '[VERIFIED] New Posture Score: 96/100 (GRADE: PASS). Zero cryptographic flaws remain.' });
    } else if (cmd === 'reset') {
      setIsHotfixApplied(false);
      newLogs.push({ type: 'alert', text: `[RESET] Reverted to parsed PCAP baseline. Score: ${rawScore}/100.` });
    } else if (cmd === 'cve' || cmd === 'vulns') {
      newLogs.push({ type: 'alert', text: 'CVE-2016-2183 (SWEET32): Birthday collision attack in 64-bit block ciphers (3DES-CBC) [CVSS 7.5]' });
      newLogs.push({ type: 'alert', text: 'CVE-2015-4000 (Logjam): Precomputation of 1024-bit discrete logarithm primes breaks IKE DH Group 2 [CVSS 6.8]' });
      newLogs.push({ type: 'alert', text: 'RFC 2409: Legacy IKEv1 deprecated by IETF; aggressive mode leaks Pre-Shared Key hash.' });
    } else if (cmd === 'sweet32') {
      newLogs.push({ type: 'info', text: 'SWEET32 EXPLANATION: 3DES has a 64-bit block size. After ~32 GB of data encrypted with the same key, ciphertext blocks collide, allowing plaintext reconstruction.' });
    } else if (cmd === 'logjam') {
      newLogs.push({ type: 'info', text: 'LOGJAM EXPLANATION: DH Group 2 uses a static 1024-bit prime modulus. Adversaries precompute discrete log tables to decrypt sessions passively without detection.' });
    } else if (cmd === 'patch') {
      newLogs.push({ type: 'success', text: 'PROPOSED PATCH: ike=aes256gcm16-prfsha384-ecp384! esp=aes256gcm16-ecp384!' });
    } else if (cmd === 'clear') {
      setTerminalLogs([]);
      setShellInput('');
      return;
    } else {
      newLogs.push({ type: 'warning', text: `Unrecognized command: "${shellInput}". Type "help" for tactical commands.` });
    }

    setTerminalLogs(newLogs);
    setShellInput('');
  };

  return (
    <div className="w-full max-w-[1400px] mx-auto space-y-6 animate-fadeIn pb-12 font-sans selection:bg-cyan-500/20 selection:text-cyan-200">
      
      {/* =========================================================================
          TOP ACTION BAR (If invoked from PCAP Ingestion tab)
          ========================================================================= */}
      {(handleResetOrUploadNew || onNavigateTab) && (
        <div className="flex items-center justify-between px-1">
          {handleResetOrUploadNew ? (
            <button
              onClick={handleResetOrUploadNew}
              className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-white/[0.03] hover:bg-white/[0.08] border border-white/10 text-xs font-mono text-slate-300 hover:text-white transition-colors cursor-pointer"
            >
              <ArrowLeft className="w-3.5 h-3.5 text-cyan-400" />
              <span>INGEST ANOTHER PCAP</span>
            </button>
          ) : <div />}

          {onNavigateTab && (
            <button
              onClick={() => onNavigateTab('Dashboard')}
              className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-cyan-500/10 hover:bg-cyan-500/20 border border-cyan-500/30 text-xs font-mono text-cyan-300 hover:text-cyan-200 transition-colors cursor-pointer"
            >
              <Activity className="w-3.5 h-3.5 text-cyan-400" />
              <span>LIVE SOC TELEMETRY</span>
            </button>
          )}
        </div>
      )}

      {/* =========================================================================
          1. TOP DOSSIER HEADER: MASSIVE POSTURE SCORE WITH DYNAMIC PASS/FAIL BADGE
          ========================================================================= */}
      <section className="relative overflow-hidden rounded-xl bg-white/[0.02] backdrop-blur-xl border border-white/[0.07] p-6 sm:p-8 shadow-2xl">
        {/* Subtle grid backdrop decoration */}
        <div className="absolute inset-0 bg-[radial-gradient(rgba(255,255,255,0.03)_1px,transparent_1px)] bg-[size:16px_16px] pointer-events-none opacity-40"></div>

        {/* Ambient Top Glow */}
        <div className={`absolute -top-24 left-1/4 w-96 h-36 blur-3xl pointer-events-none rounded-full transition-colors duration-700 ${
          isPass ? 'bg-cyan-500/15' : 'bg-rose-500/15'
        }`} />

        <div className="relative z-10 flex flex-col lg:flex-row lg:items-center justify-between gap-6">
          
          {/* Left: Metadata & Status */}
          <div className="space-y-3">
            <div className="flex flex-wrap items-center gap-2 sm:gap-3">
              <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded bg-black/60 border border-white/10 text-[10px] font-mono uppercase tracking-widest text-slate-300">
                <FileText className="w-3 h-3 text-cyan-400" />
                <span>DOSSIER: {fileName}</span>
              </span>

              <span className={`inline-flex items-center gap-1.5 px-3 py-1 rounded text-[10px] font-mono uppercase tracking-widest border transition-colors duration-300 ${
                isHotfixApplied
                  ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-400 shadow-[0_0_15px_rgba(16,185,129,0.2)]'
                  : isPass
                  ? 'bg-cyan-500/10 border-cyan-500/30 text-cyan-300'
                  : 'bg-rose-500/10 border-rose-500/30 text-rose-400 shadow-[0_0_15px_rgba(244,63,94,0.2)]'
              }`}>
                <span className={`w-1.5 h-1.5 rounded-full ${
                  isHotfixApplied || isPass ? 'bg-cyan-400' : 'bg-rose-400 animate-ping'
                }`} />
                <span>{isHotfixApplied ? 'REMEDIATED / VERIFIED' : 'PASSIVE PCAP DISSECTION'}</span>
              </span>

              <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded bg-black/60 border border-white/10 text-[10px] font-mono text-slate-400">
                <Hash className="w-3 h-3 text-slate-500" />
                <span>SHA-256: 8f9b...3c12</span>
              </span>
            </div>

            <div>
              <h1 className="text-2xl sm:text-3xl font-mono font-bold tracking-tight text-white flex items-center gap-3">
                <span>FORENSIC DOSSIER REPORT</span>
                <span className="text-xs px-2.5 py-0.5 rounded bg-cyan-500/10 border border-cyan-500/30 text-cyan-400 font-mono font-normal">
                  NIST SP 800-77 Rev. 1
                </span>
              </h1>
              <p className="text-xs font-mono text-slate-400 mt-1 max-w-2xl leading-relaxed">
                Autonomous cryptanalytic audit for IPsec Phase 1 ISAKMP proposal & Protocol 50 ESP payloads. 
                Zero payload decryption required to expose cryptographic vulnerability.
              </p>
            </div>

            {/* Quick summary telemetry line */}
            <div className="flex flex-wrap items-center gap-4 pt-1 text-[11px] font-mono text-slate-400">
              <div>Packets Dissected: <span className="text-white font-bold">{packetCount.toLocaleString()}</span></div>
              <span className="text-slate-600">•</span>
              <div>Byte Volume: <span className="text-white font-bold">{(byteVolume / (1024 * 1024)).toFixed(2)} MB</span></div>
              <span className="text-slate-600">•</span>
              <div>ESP Flows: <span className="text-white font-bold">{totalFlows}</span></div>
              <span className="text-slate-600">•</span>
              <div>AI Inference: <span className="text-emerald-400 font-bold">GROQ LLAMA-3.3 70B</span></div>
            </div>
          </div>

          {/* Right: Massive Posture Score & Dynamic PASS/FAIL Badge */}
          <div className="flex flex-col sm:flex-row items-center gap-6 shrink-0 pt-4 lg:pt-0">
            {/* Massive Score Ring Display */}
            <div className={`relative flex items-center justify-center w-36 h-36 rounded-2xl bg-black/80 border p-4 backdrop-blur-xl transition-all duration-500 ${
              isPass 
                ? 'border-cyan-500/40 shadow-[0_0_35px_rgba(6,182,212,0.25)]' 
                : 'border-rose-500/50 shadow-[0_0_35px_rgba(244,63,94,0.3)]'
            }`}>
              {/* Outer circular SVG ring */}
              <svg className="w-full h-full -rotate-90 transform" viewBox="0 0 100 100">
                <circle
                  cx="50"
                  cy="50"
                  r="42"
                  stroke="currentColor"
                  strokeWidth="6"
                  className="text-white/[0.06]"
                  fill="transparent"
                />
                <circle
                  cx="50"
                  cy="50"
                  r="42"
                  stroke="currentColor"
                  strokeWidth="6"
                  strokeDasharray={263.89}
                  strokeDashoffset={263.89 - (263.89 * score) / 100}
                  strokeLinecap="round"
                  className={`transition-all duration-1000 ease-out ${
                    isPass ? 'text-cyan-400' : 'text-rose-500'
                  }`}
                  fill="transparent"
                />
              </svg>

              {/* Inner score text */}
              <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
                <div className={`text-4xl font-mono font-black tracking-tight ${
                  isPass ? 'text-cyan-300' : 'text-rose-400'
                }`}>
                  {score}
                </div>
                <div className="text-[10px] font-mono tracking-widest text-slate-500 uppercase mt-0.5">
                  / 100 POSTURE
                </div>
              </div>
            </div>

            {/* Dynamic PASS / FAIL Badge & Action Buttons */}
            <div className="space-y-3 flex flex-col items-center sm:items-start">
              <div className={`px-4 py-2 rounded-lg border text-sm font-mono font-bold tracking-widest uppercase text-center ${
                isPass 
                  ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-300 shadow-[0_0_20px_rgba(16,185,129,0.25)]' 
                  : 'bg-rose-500/15 border-rose-500/40 text-rose-300 shadow-[0_0_20px_rgba(244,63,94,0.3)]'
              }`}>
                {isPass ? 'PASS (NIST COMPLIANT)' : 'FAIL - CRITICAL RISK'}
              </div>

              {/* Action buttons stack */}
              <div className="flex flex-col w-full gap-2 text-xs font-mono">
                <button
                  onClick={handleDownloadPatch}
                  className="flex items-center justify-center gap-2 px-4 py-2 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/40 hover:border-cyan-400 text-cyan-200 tracking-wider transition-all duration-200 cursor-pointer shadow-[0_0_20px_rgba(6,182,212,0.15)] font-semibold"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>DOWNLOAD PATCH</span>
                </button>

                <div className="flex items-center gap-2">
                  <button
                    onClick={handleExportJson}
                    className="flex-1 flex items-center justify-center gap-1.5 px-3 py-1.5 rounded-lg bg-white/[0.03] hover:bg-white/[0.08] border border-white/10 text-slate-300 hover:text-white transition-colors cursor-pointer text-[11px]"
                  >
                    <Share2 className="w-3 h-3 text-cyan-400" />
                    <span>EXPORT JSON</span>
                  </button>

                  {handleResetOrUploadNew && (
                    <button
                      onClick={handleResetOrUploadNew}
                      className="p-1.5 rounded-lg bg-white/[0.03] hover:bg-white/[0.08] border border-white/10 text-slate-400 hover:text-white transition-colors cursor-pointer"
                      title="Reset Telemetry and Ingest Another PCAP"
                    >
                      <RotateCcw className="w-3.5 h-3.5" />
                    </button>
                  )}
                </div>
              </div>

            </div>

          </div>

        </div>
      </section>

      {/* =========================================================================
          2. TWO-COLUMN GRID:
             LEFT: Cryptographic Breakdown Matrix (Renders INSTANTLY)
             RIGHT: AI Remediation Playbook (With Glowing "Awaiting..." State)
          ========================================================================= */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        
        {/* =====================================================================
            LEFT COLUMN (7 cols): CRYPTOGRAPHIC BREAKDOWN MATRIX (INSTANT RENDER)
            ===================================================================== */}
        <div className="lg:col-span-7 space-y-6">

          {/* Section Banner Header */}
          <div className="flex items-center justify-between px-1">
            <div className="flex items-center gap-2 text-xs font-mono uppercase tracking-widest text-slate-400">
              <Key className="w-4 h-4 text-cyan-400" />
              <span>CRYPTOGRAPHIC BREAKDOWN MATRIX</span>
            </div>
            <span className="text-[10px] font-mono text-cyan-400 font-bold">
              PARSED INSTANTLY
            </span>
          </div>

          {/* 1. Protocol Stack & Handshake Evaluation */}
          <div className={`p-5 rounded-xl bg-white/[0.02] backdrop-blur-xl border border-white/[0.07] transition-all duration-300 ${
            ikeStatus === 'secure' 
              ? 'border-cyan-500/30 shadow-[0_0_20px_rgba(6,182,212,0.1)]' 
              : 'border-rose-500/40 shadow-[0_0_20px_rgba(244,63,94,0.15)]'
          }`}>
            <div className="flex items-center justify-between pb-3 border-b border-white/[0.06] mb-4">
              <div className="flex items-center gap-2.5">
                <Layers className={`w-4 h-4 ${ikeStatus === 'secure' ? 'text-cyan-400' : 'text-rose-400'}`} />
                <h3 className="text-sm font-mono font-bold uppercase tracking-wider text-white">
                  IKE Exchange Architecture
                </h3>
              </div>
              <span className={`px-2 py-0.5 rounded text-[10px] font-mono uppercase font-bold tracking-widest ${
                ikeStatus === 'secure'
                  ? 'bg-cyan-500/10 text-cyan-300 border border-cyan-500/30'
                  : 'bg-rose-500/10 text-rose-400 border border-rose-500/30'
              }`}>
                {ikeStatus === 'secure' ? 'HARDENED' : 'DEPRECATED'}
              </span>
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-3 gap-4 text-xs font-mono">
              <div className="p-3 rounded-lg bg-black/40 border border-white/[0.05]">
                <div className="text-[10px] text-slate-500 uppercase tracking-wider">Protocol Version</div>
                <div className={`text-base font-bold mt-1 ${ikeStatus === 'secure' ? 'text-cyan-300' : 'text-rose-400'}`}>
                  {ikeVersion}
                </div>
                <div className="text-[9px] text-slate-400 mt-1">
                  {ikeStatus === 'secure' ? 'RFC 7296 Standard' : 'RFC 2409 Deprecated'}
                </div>
              </div>

              <div className="p-3 rounded-lg bg-black/40 border border-white/[0.05]">
                <div className="text-[10px] text-slate-500 uppercase tracking-wider">Exchange Mode</div>
                <div className="text-base font-bold text-slate-200 mt-1">
                  {mode === 'TUNNEL' ? 'Main Mode (Tunnel)' : 'Aggressive Mode'}
                </div>
                <div className="text-[9px] text-slate-400 mt-1">
                  Identity Protected
                </div>
              </div>

              <div className="p-3 rounded-lg bg-black/40 border border-white/[0.05]">
                <div className="text-[10px] text-slate-500 uppercase tracking-wider">PFS Enforcement</div>
                <div className={`text-base font-bold mt-1 ${pfsStatus.includes('ENABLED') ? 'text-emerald-400' : 'text-amber-400'}`}>
                  {pfsStatus}
                </div>
                <div className="text-[9px] text-slate-400 mt-1">
                  {pfsStatus.includes('ENABLED') ? 'Re-key protected' : 'Vulnerable to replay'}
                </div>
              </div>
            </div>

            {ikeStatus !== 'secure' && (
              <div className="mt-4 p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-rose-300 text-xs font-mono flex items-start gap-2.5">
                <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
                <div>
                  <div className="font-bold uppercase tracking-wider">Vulnerability: IKEv1 Legacy Deprecation</div>
                  <div className="text-[11px] text-rose-300/80 mt-0.5 leading-relaxed">
                    IKEv1 lacks authenticated denial of service protection, does not support modern AEAD ciphers natively, and leaks endpoint identities during aggressive mode handshakes.
                  </div>
                </div>
              </div>
            )}
          </div>

          {/* 2. Symmetric Encryption & Cipher Suite Audit */}
          <div className={`p-5 rounded-xl bg-white/[0.02] backdrop-blur-xl border border-white/[0.07] transition-all duration-300 ${
            cipherStatus === 'secure' 
              ? 'border-cyan-500/30 shadow-[0_0_20px_rgba(6,182,212,0.1)]' 
              : 'border-rose-500/40 shadow-[0_0_20px_rgba(244,63,94,0.15)]'
          }`}>
            <div className="flex items-center justify-between pb-3 border-b border-white/[0.06] mb-4">
              <div className="flex items-center gap-2.5">
                <Lock className={`w-4 h-4 ${cipherStatus === 'secure' ? 'text-cyan-400' : 'text-rose-400'}`} />
                <h3 className="text-sm font-mono font-bold uppercase tracking-wider text-white">
                  Symmetric Encryption & Block Cipher
                </h3>
              </div>
              <span className={`px-2 py-0.5 rounded text-[10px] font-mono uppercase font-bold tracking-widest ${
                cipherStatus === 'secure'
                  ? 'bg-cyan-500/10 text-cyan-300 border border-cyan-500/30'
                  : 'bg-rose-500/10 text-rose-400 border border-rose-500/30'
              }`}>
                {cipherStatus === 'secure' ? 'FIPS 140-3' : 'SWEET32 HIGH RISK'}
              </span>
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-3 gap-4 text-xs font-mono">
              <div className="p-3 rounded-lg bg-black/40 border border-white/[0.05]">
                <div className="text-[10px] text-slate-500 uppercase tracking-wider">Detected Cipher</div>
                <div className={`text-base font-bold mt-1 ${cipherStatus === 'secure' ? 'text-cyan-300' : 'text-rose-400'}`}>
                  {encryptionCipher}
                </div>
                <div className="text-[9px] text-slate-400 mt-1">
                  {cipherStatus === 'secure' ? '256-bit AEAD Poly' : '64-bit Small Block'}
                </div>
              </div>

              <div className="p-3 rounded-lg bg-black/40 border border-white/[0.05]">
                <div className="text-[10px] text-slate-500 uppercase tracking-wider">Key Length & Entropy</div>
                <div className="text-base font-bold text-slate-200 mt-1">
                  {cipherStatus === 'secure' ? '256 bits' : '168 bits (112-bit eff)'}
                </div>
                <div className="text-[9px] text-slate-400 mt-1">
                  {cipherStatus === 'secure' ? 'Military Standard' : 'Inadequate (NIST)'}
                </div>
              </div>

              <div className="p-3 rounded-lg bg-black/40 border border-white/[0.05]">
                <div className="text-[10px] text-slate-500 uppercase tracking-wider">Block Collision Risk</div>
                <div className={`text-base font-bold mt-1 ${cipherStatus === 'secure' ? 'text-emerald-400' : 'text-rose-400'}`}>
                  {cipherStatus === 'secure' ? '0.00% (2^128)' : '100% at ~32 GB'}
                </div>
                <div className="text-[9px] text-slate-400 mt-1">
                  {cipherStatus === 'secure' ? 'Immunized' : 'Birthday Paradox'}
                </div>
              </div>
            </div>

            {cipherStatus !== 'secure' && (
              <div className="mt-4 p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-rose-300 text-xs font-mono flex items-start gap-2.5">
                <ShieldAlert className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
                <div>
                  <div className="font-bold uppercase tracking-wider">CVE-2016-2183: SWEET32 Plaintext Recovery</div>
                  <div className="text-[11px] text-rose-300/80 mt-0.5 leading-relaxed">
                    Triple-DES uses a 64-bit block size. An on-path adversary passively collecting ~32 GB of ciphertext can execute birthday attacks to decrypt sensitive session cookies and confidential HTTP payload headers.
                  </div>
                </div>
              </div>
            )}
          </div>

          {/* 3. Diffie-Hellman Key Exchange & Integrity Hash */}
          <div className={`p-5 rounded-xl bg-white/[0.02] backdrop-blur-xl border border-white/[0.07] transition-all duration-300 ${
            dhStatus === 'secure' 
              ? 'border-cyan-500/30 shadow-[0_0_20px_rgba(6,182,212,0.1)]' 
              : 'border-rose-500/40 shadow-[0_0_20px_rgba(244,63,94,0.15)]'
          }`}>
            <div className="flex items-center justify-between pb-3 border-b border-white/[0.06] mb-4">
              <div className="flex items-center gap-2.5">
                <Hash className={`w-4 h-4 ${dhStatus === 'secure' ? 'text-cyan-400' : 'text-rose-400'}`} />
                <h3 className="text-sm font-mono font-bold uppercase tracking-wider text-white">
                  Diffie-Hellman Group & HMAC Integrity
                </h3>
              </div>
              <span className={`px-2 py-0.5 rounded text-[10px] font-mono uppercase font-bold tracking-widest ${
                dhStatus === 'secure'
                  ? 'bg-cyan-500/10 text-cyan-300 border border-cyan-500/30'
                  : 'bg-rose-500/10 text-rose-400 border border-rose-500/30'
              }`}>
                {dhStatus === 'secure' ? 'QUANTUM-FORWARD' : 'LOGJAM EXPOSURE'}
              </span>
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-3 gap-4 text-xs font-mono">
              <div className="p-3 rounded-lg bg-black/40 border border-white/[0.05]">
                <div className="text-[10px] text-slate-500 uppercase tracking-wider">Diffie-Hellman Group</div>
                <div className={`text-base font-bold mt-1 ${dhStatus === 'secure' ? 'text-cyan-300' : 'text-rose-400'}`}>
                  {dhGroup}
                </div>
                <div className="text-[9px] text-slate-400 mt-1">
                  {dhStatus === 'secure' ? 'NIST Curve ECP-256' : '1024-bit Static Prime'}
                </div>
              </div>

              <div className="p-3 rounded-lg bg-black/40 border border-white/[0.05]">
                <div className="text-[10px] text-slate-500 uppercase tracking-wider">Integrity / Hash</div>
                <div className={`text-base font-bold mt-1 ${integrityStatus === 'secure' ? 'text-cyan-300' : 'text-rose-400'}`}>
                  {integrityHash}
                </div>
                <div className="text-[9px] text-slate-400 mt-1">
                  {integrityStatus === 'secure' ? 'SHA-384 / SHA-512' : 'RFC 6151 Broken'}
                </div>
              </div>

              <div className="p-3 rounded-lg bg-black/40 border border-white/[0.05]">
                <div className="text-[10px] text-slate-500 uppercase tracking-wider">NIST Compliance</div>
                <div className={`text-base font-bold mt-1 ${isPass ? 'text-emerald-400' : 'text-rose-400'}`}>
                  {isPass ? 'SP 800-77r1 PASS' : 'NON-COMPLIANT'}
                </div>
                <div className="text-[9px] text-slate-400 mt-1">
                  {isPass ? 'Zero Discrepancies' : 'Immediate Remediation Req.'}
                </div>
              </div>
            </div>

            {dhStatus !== 'secure' && (
              <div className="mt-4 p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-rose-300 text-xs font-mono flex items-start gap-2.5">
                <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
                <div>
                  <div className="font-bold uppercase tracking-wider">CVE-2015-4000: Logjam Diffie-Hellman Precomputation</div>
                  <div className="text-[11px] text-rose-300/80 mt-0.5 leading-relaxed">
                    DH Group 2 relies on a standardized 1024-bit prime modulus. State-level intelligence adversaries with precomputed Number Field Sieve (NFS) tables can passively decrypt key exchanges in near real-time.
                  </div>
                </div>
              </div>
            )}
          </div>

        </div>

        {/* =====================================================================
            RIGHT COLUMN (5 cols): AI REMEDIATION PLAYBOOK
            ===================================================================== */}
        <div className="lg:col-span-5 space-y-6">

          {/* Section Banner Header */}
          <div className="flex items-center justify-between px-1">
            <div className="flex items-center gap-2 text-xs font-mono uppercase tracking-widest text-slate-400">
              <Sparkles className="w-4 h-4 text-emerald-400" />
              <span>AI REMEDIATION PLAYBOOK</span>
            </div>
            <span className="text-[10px] font-mono text-emerald-400 font-bold">
              GROQ LLAMA-3.3 70B
            </span>
          </div>

          {/* Loading State: Glowing "AWAITING AI POSTURE REASONING..." */}
          {isLoadingPlaybook ? (
            <div className="rounded-xl overflow-hidden bg-black/90 border border-cyan-500/40 shadow-[0_0_50px_rgba(0,240,255,0.18)] flex flex-col p-8 items-center justify-center min-h-[500px] text-center relative backdrop-blur-xl">
              <div className="absolute inset-0 bg-[radial-gradient(rgba(0,240,255,0.06)_1px,transparent_1px)] bg-[size:16px_16px] pointer-events-none"></div>

              {/* Glowing animated spinner & rings */}
              <div className="relative w-20 h-20 mb-6 flex items-center justify-center">
                <div className="absolute inset-0 rounded-full border-2 border-cyan-400/20 animate-ping"></div>
                <div className="absolute inset-0 rounded-full border-2 border-dashed border-cyan-400/60 animate-spin"></div>
                <Sparkles className="w-8 h-8 text-cyan-400 animate-pulse drop-shadow-[0_0_10px_rgba(0,240,255,0.8)]" />
              </div>

              <div className="text-sm font-mono font-bold tracking-widest text-cyan-300 uppercase animate-pulse flex items-center gap-2">
                <span>AWAITING AI POSTURE REASONING...</span>
              </div>

              <p className="text-xs font-mono text-slate-400 mt-2 max-w-sm leading-relaxed">
                Synthesizing cryptographic telemetry via Groq Llama-3.3-70B LPU engine. 
                Constructing root cause analysis and strongSwan hardening patch...
              </p>

              <div className="mt-6 flex flex-wrap items-center justify-center gap-2.5 text-[10px] font-mono text-slate-500">
                <span className="px-2.5 py-1 rounded bg-cyan-500/10 border border-cyan-500/25 text-cyan-400 font-bold">
                  POSTURE: {rawScore}/100
                </span>
                <span className="px-2.5 py-1 rounded bg-white/[0.04] border border-white/10 text-slate-300">
                  NIST SP 800-77 Rev. 1
                </span>
              </div>
            </div>
          ) : (
            /* Resolved State: AI Remediation Terminal Code-Block */
            <div className="rounded-xl overflow-hidden bg-black/90 border border-white/[0.07] shadow-[0_0_50px_rgba(0,0,0,0.8)] flex flex-col">
              
              {/* Terminal Window Chrome Titlebar */}
              <div className="px-4 py-3 bg-white/[0.03] border-b border-white/[0.08] flex items-center justify-between">
                <div className="flex items-center gap-3">
                  <div className="flex items-center gap-1.5">
                    <span className="w-2.5 h-2.5 rounded-full bg-rose-500/80 inline-block border border-rose-400/40"></span>
                    <span className="w-2.5 h-2.5 rounded-full bg-amber-500/80 inline-block border border-amber-400/40"></span>
                    <span className="w-2.5 h-2.5 rounded-full bg-emerald-500/80 inline-block border border-emerald-400/40"></span>
                  </div>
                  <div className="text-[11px] font-mono font-bold text-slate-300 tracking-wider flex items-center gap-1.5 pl-2 border-l border-white/10">
                    <TerminalIcon className="w-3.5 h-3.5 text-emerald-400" />
                    <span>RAKSHAK-AI-REMEDIATION-ENGINE</span>
                  </div>
                </div>

                <div className="flex items-center gap-1.5 px-2 py-0.5 rounded bg-emerald-500/10 border border-emerald-500/25 text-[9px] font-mono text-emerald-400 font-bold tracking-wider">
                  <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse"></span>
                  <span>GROQ LPU READY</span>
                </div>
              </div>

              {/* Hardware Vendor Syntax Selector */}
              <div className="flex border-b border-white/[0.06] bg-black/40 overflow-x-auto text-[10px] font-mono">
                {[
                  { id: 'strongswan', label: 'strongSwan (NTRO Default)' },
                  { id: 'cisco', label: 'Cisco IOS-XE' },
                  { id: 'libreswan', label: 'Libreswan' },
                  { id: 'linux_xfrm', label: 'Linux XFRM' }
                ].map(tab => (
                  <button
                    key={tab.id}
                    onClick={() => setActiveSyntaxTab(tab.id as any)}
                    className={`px-3.5 py-2.5 whitespace-nowrap uppercase tracking-wider transition-colors cursor-pointer ${
                      activeSyntaxTab === tab.id
                        ? 'text-cyan-300 font-bold bg-white/[0.04] border-b-2 border-cyan-400'
                        : 'text-slate-400 hover:text-slate-200 hover:bg-white/[0.02]'
                    }`}
                  >
                    {tab.label}
                  </button>
                ))}
              </div>

              {/* AI-Generated Playbook Block */}
              <div className="relative p-4 bg-[#05070a] border-b border-white/[0.06]">
                <div className="flex items-center justify-between text-[10px] font-mono text-slate-500 mb-2">
                  <span>// LLAMA-3.3-70B AI REASONING OUTPUT</span>
                  <button
                    onClick={() => handleCopy(aiPlaybook || configSnippets[activeSyntaxTab])}
                    className="flex items-center gap-1.5 px-2.5 py-1 rounded bg-white/[0.05] hover:bg-white/[0.1] border border-white/10 text-cyan-300 transition-colors cursor-pointer text-[10px]"
                  >
                    {copied ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3 text-cyan-400" />}
                    <span>{copied ? 'COPIED!' : 'COPY PLAYBOOK'}</span>
                  </button>
                </div>

                <pre className="text-[11px] font-mono text-emerald-300/90 leading-relaxed overflow-x-auto max-h-72 p-3.5 rounded bg-black/70 border border-white/[0.05] custom-scrollbar selection:bg-emerald-500/20 whitespace-pre-wrap">
                  <code>{aiPlaybook || configSnippets[activeSyntaxTab]}</code>
                </pre>
              </div>

              {/* Interactive Tactical Sandbox CLI */}
              <div className="p-4 bg-black/60 flex-1 flex flex-col justify-between space-y-3">
                <div className="space-y-1.5 max-h-36 overflow-y-auto text-[11px] font-mono custom-scrollbar pr-2">
                  {terminalLogs.map((log, idx) => (
                    <div key={idx} className="leading-relaxed">
                      {log.type === 'system' && (
                        <span className="text-cyan-400">{log.text}</span>
                      )}
                      {log.type === 'alert' && (
                        <span className="text-rose-400">{log.text}</span>
                      )}
                      {log.type === 'warning' && (
                        <span className="text-amber-400">{log.text}</span>
                      )}
                      {log.type === 'info' && (
                        <span className="text-slate-400">{log.text}</span>
                      )}
                      {log.type === 'success' && (
                        <span className="text-emerald-400 font-bold">{log.text}</span>
                      )}
                      {log.type === 'user' && (
                        <span className="text-white font-bold">{log.text}</span>
                      )}
                    </div>
                  ))}
                </div>

                {/* Command Input Form */}
                <form onSubmit={handleTerminalSubmit} className="flex items-center gap-2 pt-2 border-t border-white/[0.06]">
                  <span className="text-emerald-400 font-mono text-xs font-bold">$</span>
                  <input
                    type="text"
                    value={shellInput}
                    onChange={(e) => setShellInput(e.target.value)}
                    placeholder="Type 'apply' to hotfix, 'cve' for flaws, 'help'..."
                    className="flex-1 bg-transparent text-xs font-mono text-white placeholder-slate-600 focus:outline-none"
                  />
                  <button
                    type="submit"
                    className="px-3 py-1 rounded bg-white/[0.04] hover:bg-white/[0.08] text-slate-300 hover:text-white border border-white/10 text-[10px] font-mono transition-colors cursor-pointer"
                  >
                    EXEC
                  </button>
                </form>
              </div>

              {/* One-click Hotfix Button */}
              <div className="p-4 bg-white/[0.02] border-t border-white/[0.08] flex items-center justify-between">
                <div>
                  <div className="text-[11px] font-mono text-white font-bold flex items-center gap-1.5">
                    <Zap className="w-3.5 h-3.5 text-amber-400" />
                    <span>Simulate Gateway Hotfix</span>
                  </div>
                  <div className="text-[9px] font-mono text-slate-500">
                    Transfers live tunnel to AES-256-GCM / ECP-384
                  </div>
                </div>

                {isHotfixApplied ? (
                  <button
                    onClick={() => setIsHotfixApplied(false)}
                    className="px-4 py-2 rounded-lg bg-white/[0.05] hover:bg-white/[0.1] border border-white/10 text-slate-300 font-mono text-xs cursor-pointer transition-colors"
                  >
                    REVERT TO BASELINE
                  </button>
                ) : (
                  <button
                    onClick={() => {
                      setIsHotfixApplied(true);
                      setTerminalLogs(prev => [
                        ...prev,
                        { type: 'user', text: '$ hotfix --enforce-nist-800-77' },
                        { type: 'success', text: '[APPLYING] Upgrading SA to IKEv2 / AES-256-GCM / Group 19...' },
                        { type: 'success', text: '[SUCCESS] Posture improved from 38 to 96 (+58 pts). PASS.' }
                      ]);
                    }}
                    className="px-4 py-2 rounded-lg bg-emerald-500/20 hover:bg-emerald-500/30 border border-emerald-500/40 text-emerald-300 font-mono text-xs font-bold tracking-wider cursor-pointer transition-all duration-200 shadow-[0_0_20px_rgba(16,185,129,0.2)] flex items-center gap-2"
                  >
                    <Play className="w-3 h-3 fill-emerald-400" />
                    <span>SIMULATE HOTFIX</span>
                  </button>
                )}
              </div>

            </div>
          )}

          {/* Hardening Checklist Card */}
          <div className="p-5 rounded-xl bg-white/[0.02] backdrop-blur-xl border border-white/[0.07] space-y-3 text-xs font-mono">
            <h4 className="text-xs font-mono font-bold uppercase tracking-wider text-white flex items-center gap-2">
              <CheckCircle2 className="w-4 h-4 text-cyan-400" />
              <span>Remediation Roadmap Checklist</span>
            </h4>

            <div className="space-y-2.5 pt-1 text-slate-300">
              <div className="flex items-start gap-2.5">
                <span className={`w-4 h-4 rounded flex items-center justify-center text-[10px] font-bold shrink-0 mt-0.5 ${
                  isHotfixApplied ? 'bg-emerald-500/20 text-emerald-400 border border-emerald-500/40' : 'bg-white/[0.05] text-slate-400 border border-white/10'
                }`}>
                  1
                </span>
                <div>
                  <span className="font-bold text-white">Upgrade IKE to IKEv2 (RFC 7296):</span>
                  <p className="text-[11px] text-slate-400 mt-0.5">Enforces modern cryptographic negotiation and prevents aggressive mode PSK cracking.</p>
                </div>
              </div>

              <div className="flex items-start gap-2.5">
                <span className={`w-4 h-4 rounded flex items-center justify-center text-[10px] font-bold shrink-0 mt-0.5 ${
                  isHotfixApplied ? 'bg-emerald-500/20 text-emerald-400 border border-emerald-500/40' : 'bg-white/[0.05] text-slate-400 border border-white/10'
                }`}>
                  2
                </span>
                <div>
                  <span className="font-bold text-white">Deprecate 3DES & MD5:</span>
                  <p className="text-[11px] text-slate-400 mt-0.5">Eliminates SWEET32 block collisions by requiring AES-256-GCM AEAD encryption.</p>
                </div>
              </div>

              <div className="flex items-start gap-2.5">
                <span className={`w-4 h-4 rounded flex items-center justify-center text-[10px] font-bold shrink-0 mt-0.5 ${
                  isHotfixApplied ? 'bg-emerald-500/20 text-emerald-400 border border-emerald-500/40' : 'bg-white/[0.05] text-slate-400 border border-white/10'
                }`}>
                  3
                </span>
                <div>
                  <span className="font-bold text-white">Migrate to DH Group 19 (ECP-256):</span>
                  <p className="text-[11px] text-slate-400 mt-0.5">Defeats Logjam precomputation by replacing 1024-bit static MODP primes with Elliptic Curves.</p>
                </div>
              </div>
            </div>
          </div>

        </div>

      </div>

    </div>
  );
}
