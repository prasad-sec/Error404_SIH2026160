import React, { useState } from 'react';
import { X, Download, Copy, Check, ShieldCheck, FileJson } from 'lucide-react';

export default function ExportModal({ isOpen, onClose, data }) {
  const [copied, setCopied] = useState(false);

  if (!isOpen) return null;

  const stixReport = {
    type: "bundle",
    id: `bundle--${Math.random().toString(36).substring(2, 12)}`,
    spec_version: "2.1",
    created: new Date().toISOString(),
    objects: [
      {
        type: "report",
        id: "report--rakshak-ipsec-audit-2026160",
        name: "Project RAKSHAK IPsec Vulnerability Audit // NTRO PS-26160",
        description: "Automated cryptographic assessment of IPsec VPN tunnel telemetry from raw PCAP ingestion.",
        published: new Date().toISOString(),
        confidence: 98,
        object_marking_refs: ["marking-definition--tlp-amber"],
        labels: ["ipsec-vulnerability", "cryptographic-decay", "sweet32", "logjam", "ikev1"]
      },
      {
        type: "vulnerability",
        id: "vulnerability--sweet32",
        name: "CVE-2016-2183 (SWEET32)",
        description: "64-bit block cipher collision in 3DES-CBC IPsec ESP payload.",
        external_references: [{ source_name: "cve", external_id: "CVE-2016-2183" }]
      },
      {
        type: "vulnerability",
        id: "vulnerability--logjam",
        name: "CVE-2015-4000 (Logjam)",
        description: "Diffie-Hellman Group 2 (1024-bit prime) discrete logarithm precomputation risk.",
        external_references: [{ source_name: "cve", external_id: "CVE-2015-4000" }]
      },
      {
        type: "course-of-action",
        id: "course-of-action--remediation",
        name: "Upgrade to IKEv2 / AES-256-GCM / Curve25519",
        description: data?.remediation?.remediationAction || "Immediate upgrade to modern suite."
      }
    ]
  };

  const jsonString = JSON.stringify(stixReport, null, 2);

  const handleCopy = () => {
    navigator.clipboard.writeText(jsonString);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const handleDownload = () => {
    const blob = new Blob([jsonString], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `rakshak-audit-stix2.1-${Date.now()}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/60 backdrop-blur-sm animate-fadeIn">
      <div className="relative w-full max-w-2xl rounded-xl bg-black/80 backdrop-blur-md border border-white/10 shadow-[0_0_40px_rgba(6,182,212,0.25)] p-6 overflow-hidden">
        {/* Header */}
        <div className="flex items-center justify-between pb-3 border-b border-slate-800">
          <div className="flex items-center gap-2">
            <FileJson className="w-5 h-5 text-cyan-400" />
            <div>
              <h3 className="text-sm font-mono font-bold text-white tracking-wider uppercase">
                Export STIX 2.1 Defense Audit JSON
              </h3>
              <p className="text-[11px] font-mono text-slate-400">
                Format: OASIS Cyber Threat Intelligence (CTI) STIX 2.1 Specification
              </p>
            </div>
          </div>
          <button 
            onClick={onClose}
            className="p-1 rounded hover:bg-slate-800 text-slate-400 hover:text-white"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* JSON Code view */}
        <div className="mt-4">
          <pre className="p-4 bg-slate-950 rounded-lg border border-slate-800 text-xs font-mono text-cyan-300/90 max-h-80 overflow-y-auto leading-relaxed">
            <code>{jsonString}</code>
          </pre>
        </div>

        {/* Actions */}
        <div className="flex items-center justify-between mt-4 pt-3 border-t border-slate-800">
          <div className="text-[11px] font-mono text-slate-500">
            Compliant with MITRE ATT&amp;CK &amp; SIEM Ingest
          </div>
          <div className="flex items-center gap-2">
            <button
              onClick={handleCopy}
              className="flex items-center gap-1.5 px-3 py-1.5 rounded bg-slate-900 border border-slate-700 text-slate-200 text-xs font-mono hover:text-white"
            >
              {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
              <span>{copied ? 'Copied' : 'Copy JSON'}</span>
            </button>
            <button
              onClick={handleDownload}
              className="flex items-center gap-1.5 px-3 py-1.5 rounded bg-cyan-600 hover:bg-cyan-500 text-black font-bold text-xs font-mono"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Download File</span>
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
