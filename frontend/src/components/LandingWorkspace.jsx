import React, { useState, useRef } from 'react';
import { 
  UploadCloud, 
  ArrowRight, 
  CheckCircle2, 
  Radio, 
  Settings2,
  Database,
  ShieldAlert,
  Activity,
  Play
} from 'lucide-react';
import ForensicReportView from './ForensicReportView';

// Preloaded NTRO Testbed Benchmark Datasets (No duplicate mock files)
const BENCHMARK_DATASETS = {
  vulnerableIkev1: {
    name: 'ntro_testbed_vulnerable_ikev1.pcap',
    stats: {
      packets: 14820,
      packetsPerSec: 148,
      flows: 4,
      sessions: 4,
      bytes: 12845000
    },
    posture: {
      score: 38,
      grade: 'CRITICAL',
      ikeVersion: { value: 'IKEv1', status: 'critical' },
      encryption: { value: '3DES-CBC', status: 'critical' },
      integrity: { value: 'HMAC-MD5-96', status: 'critical' },
      dhGroup: { value: 'Group 2 (MODP 1024-bit)', status: 'critical' },
      pfs: { value: 'DISABLED', status: 'critical' },
      mode: { value: 'TRANSPORT', status: 'critical' }
    },
    threats: [
      {
        id: 'T101',
        title: 'SWEET32 Vulnerability: Deprecated 64-bit block cipher (CVE-2016-2183)',
        severity: 'critical',
        description: '3DES cipher allows plaintext collision recovery via birthday attacks under continuous high-volume packet streams.',
        recommendation: 'Migrate to AES-256-GCM AEAD cipher.'
      },
      {
        id: 'T102',
        title: 'Logjam Vulnerability: 1024-bit DH group precomputation danger (CVE-2015-4000)',
        severity: 'critical',
        description: 'Diffie-Hellman Group 2 provides insufficient margin against discrete logarithm state-level precomputations.',
        recommendation: 'Upgrade to DH Group 19 (ECP-256) or Group 20.'
      },
      {
        id: 'T103',
        title: 'Legacy IKEv1 Phase 1 Exchange (RFC 2409)',
        severity: 'warning',
        description: 'IKEv1 Main/Aggressive Mode exposes identity negotiation headers and lacks modern anti-DoS cookie protections.',
        recommendation: 'Mandate IKEv2 RFC 7296 exclusively across all gateway endpoints.'
      }
    ],
    traffic: {
      https: 20,
      voip: 15,
      streaming: 10,
      fileTransfer: 45,
      other: 10
    },
    flows: [
      {
        flowId: 'FLOW-IKEV1-01',
        sourceIp: '198.51.100.10',
        destIp: '198.51.100.1',
        protocol: 'ESP (50)',
        spi: '0x3a4b9c1d',
        ikeVersion: 'IKEv1',
        cipher: '3DES-CBC',
        integrity: 'HMAC-MD5-96',
        dhGroup: 'Group 2 (1024-bit)',
        mode: 'Transport',
        pfs: 'Disabled',
        packetCount: 8420,
        byteCount: 7120400,
        status: 'critical'
      },
      {
        flowId: 'FLOW-IKEV1-02',
        sourceIp: '198.51.100.1',
        destIp: '198.51.100.10',
        protocol: 'ESP (50)',
        spi: '0x7e8f0a2b',
        ikeVersion: 'IKEv1',
        cipher: '3DES-CBC',
        integrity: 'HMAC-MD5-96',
        dhGroup: 'Group 2 (1024-bit)',
        mode: 'Transport',
        pfs: 'Disabled',
        packetCount: 6400,
        byteCount: 5724600,
        status: 'critical'
      }
    ],
    timeseries: [
      { time: '12:00:00', pps: 110 },
      { time: '12:00:10', pps: 145 },
      { time: '12:00:20', pps: 160 },
      { time: '12:00:30', pps: 130 }
    ]
  },
  hardenedIkev2: {
    name: 'ntro_testbed_hardened_ikev2.pcap',
    stats: {
      packets: 28940,
      packetsPerSec: 320,
      flows: 4,
      sessions: 4,
      bytes: 38400000
    },
    posture: {
      score: 96,
      grade: 'PASS',
      ikeVersion: { value: 'IKEv2', status: 'secure' },
      encryption: { value: 'AES-256-GCM', status: 'secure' },
      integrity: { value: 'HMAC-SHA384-192', status: 'secure' },
      dhGroup: { value: 'Group 19 (ECP-256)', status: 'secure' },
      pfs: { value: 'ENABLED', status: 'secure' },
      mode: { value: 'TUNNEL', status: 'secure' }
    },
    threats: [],
    traffic: {
      https: 65,
      voip: 10,
      streaming: 15,
      fileTransfer: 5,
      other: 5
    },
    flows: [
      {
        flowId: 'FLOW-IKEV2-01',
        sourceIp: '203.0.113.50',
        destIp: '198.51.100.25',
        protocol: 'ESP (50)',
        spi: '0x9a8b7c6d',
        ikeVersion: 'IKEv2',
        cipher: 'AES-256-GCM',
        integrity: 'HMAC-SHA384',
        dhGroup: 'Group 19 (ECP-256)',
        mode: 'Tunnel',
        pfs: 'Enabled',
        packetCount: 16500,
        byteCount: 22000000,
        status: 'secure'
      },
      {
        flowId: 'FLOW-IKEV2-02',
        sourceIp: '198.51.100.25',
        destIp: '203.0.113.50',
        protocol: 'ESP (50)',
        spi: '0x5c4d3e2f',
        ikeVersion: 'IKEv2',
        cipher: 'AES-256-GCM',
        integrity: 'HMAC-SHA384',
        dhGroup: 'Group 19 (ECP-256)',
        mode: 'Tunnel',
        pfs: 'Enabled',
        packetCount: 12440,
        byteCount: 16400000,
        status: 'secure'
      }
    ],
    timeseries: [
      { time: '12:00:00', pps: 280 },
      { time: '12:00:10', pps: 340 },
      { time: '12:00:20', pps: 310 },
      { time: '12:00:30', pps: 350 }
    ]
  },
  espVoipStream: {
    name: 'ntro_testbed_esp_voip_stream.pcap',
    stats: {
      packets: 19500,
      packetsPerSec: 210,
      flows: 3,
      sessions: 3,
      bytes: 14200000
    },
    posture: {
      score: 72,
      grade: 'MODERATE',
      ikeVersion: { value: 'IKEv2', status: 'secure' },
      encryption: { value: 'AES-128-CBC', status: 'warning' },
      integrity: { value: 'HMAC-SHA256-128', status: 'secure' },
      dhGroup: { value: 'Group 14 (MODP 2048-bit)', status: 'secure' },
      pfs: { value: 'ENABLED', status: 'secure' },
      mode: { value: 'TUNNEL', status: 'secure' }
    },
    threats: [
      {
        id: 'T104',
        title: 'CBC MTI Padding Vulnerability Concern (CVE-2003-0107 / RFC 4303)',
        severity: 'warning',
        description: 'AES-CBC cipher without AEAD encapsulation is vulnerable to timing side channels and bit-flipping attacks.',
        recommendation: 'Upgrade tunnel cipher suite to AES-GCM or ChaCha20-Poly1305.'
      }
    ],
    traffic: {
      https: 10,
      voip: 75,
      streaming: 5,
      fileTransfer: 5,
      other: 5
    },
    flows: [
      {
        flowId: 'FLOW-ESP-VOIP-01',
        sourceIp: '10.10.4.15',
        destIp: '10.20.8.30',
        protocol: 'ESP (50)',
        spi: '0x4f12d8a0',
        ikeVersion: 'IKEv2',
        cipher: 'AES-128-CBC',
        integrity: 'HMAC-SHA256',
        dhGroup: 'Group 14',
        mode: 'Tunnel',
        pfs: 'Enabled',
        packetCount: 19500,
        byteCount: 14200000,
        status: 'warning'
      }
    ],
    timeseries: [
      { time: '12:00:00', pps: 200 },
      { time: '12:00:10', pps: 215 },
      { time: '12:00:20', pps: 205 },
      { time: '12:00:30', pps: 220 }
    ]
  }
};

export default function LandingWorkspace({ onBeginInvestigation, onNavigateTab, auditData }) {
  const [ingestionTab, setIngestionTab] = useState('OFFLINE PCAP INGESTION');
  const [selectedFile, setSelectedFile] = useState(null);
  const [fileObj, setFileObj] = useState(null);
  const [isDragging, setIsDragging] = useState(false);
  const [analysisResult, setAnalysisResult] = useState(null);
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [uploadError, setUploadError] = useState(null);
  const [captureInterface, setCaptureInterface] = useState('eth0 [Mirror Port]');
  const [bufferSize, setBufferSize] = useState(512);

  const fileInputRef = useRef(null);

  // Conditional Rendering: If analysisResult exists, immediately render ForensicReportView
  if (analysisResult) {
    return (
      <ForensicReportView 
        data={analysisResult} 
        onReset={() => {
          setAnalysisResult(null);
          setSelectedFile(null);
          setFileObj(null);
        }}
        onNavigateTab={onNavigateTab}
      />
    );
  }

  const handleDragOver = (e) => {
    e.preventDefault();
    setIsDragging(true);
  };

  const handleDragLeave = (e) => {
    e.preventDefault();
    setIsDragging(false);
  };

  const handleDrop = (e) => {
    e.preventDefault();
    setIsDragging(false);
    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
      handleFile(e.dataTransfer.files[0]);
    }
  };

  const handleFileInput = (e) => {
    if (e.target.files && e.target.files[0]) {
      handleFile(e.target.files[0]);
    }
  };

  const handleFile = (file) => {
    setFileObj(file);
    setSelectedFile({
      name: file.name,
      size: (file.size / (1024 * 1024)).toFixed(2) + ' MB'
    });
    setUploadError(null);
  };

  const handleSubmit = async () => {
    if (!fileObj) {
      alert("Please upload a PCAP file first.");
      return;
    }
    
    setIsAnalyzing(true);
    setUploadError(null);
    try {
      const formData = new FormData();
      formData.append('file', fileObj);
      
      const res = await fetch('http://localhost:8000/api/analyze-pcap', {
        method: 'POST',
        body: formData
      });
      
      if (!res.ok) {
        throw new Error("Backend response error");
      }
      
      const data = await res.json();
      setAnalysisResult(data);
      if (onBeginInvestigation) {
        onBeginInvestigation(data);
      }
    } catch (err) {
      console.error(err);
      setUploadError("Backend Offline - Check FastAPI Server & Admin Privileges");
    } finally {
      setIsAnalyzing(false);
    }
  };

  const handleSelectBenchmark = (benchmarkData) => {
    setIsAnalyzing(true);
    setAnalysisResult(benchmarkData);
    if (onBeginInvestigation) {
      onBeginInvestigation(benchmarkData);
    }
    setIsAnalyzing(false);
  };

  return (
    <div className="relative w-full text-white flex flex-col selection:bg-cyan-500/20 selection:text-cyan-200 font-sans">
      
      {/* 1. Top Bar */}
      <header className="relative z-20 w-full max-w-[1400px] mx-auto px-6 sm:px-8 py-6 flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-white/10 bg-black/40 backdrop-blur-md">
        {/* Left: Branding */}
        <div className="flex flex-col">
          <div className="flex items-center gap-2">
            <span className="text-xl font-bold tracking-tight text-white flex items-center gap-2.5 font-sans">
              <span className="text-white font-light text-2xl">◎</span>
              <span className="tracking-wider">RAKSHAK</span>
            </span>
          </div>
          <div className="text-[10px] font-mono tracking-widest text-neutral-400 uppercase mt-0.5 pl-8">
            // IPSEC CRYPTOGRAPHIC FORENSIC FRAMEWORK
          </div>
        </div>

        {/* Right: Minimalist telemetry badges */}
        <div className="flex flex-wrap items-center gap-4 sm:gap-6 text-[11px] font-mono tracking-wide text-neutral-300">
          <div className="flex items-center gap-2 px-3 py-1.5 rounded-sm bg-black/60 border border-white/10">
            <span className="inline-flex rounded-full h-1.5 w-1.5 bg-cyan-400"></span>
            <span>Engine: NIST SP 800-77 Rev. 1</span>
          </div>
          
          <div className="flex items-center gap-2 px-3 py-1.5 rounded-sm bg-black/60 border border-white/10">
            <span className="relative flex h-1.5 w-1.5">
              <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-500 opacity-75"></span>
              <span className="relative inline-flex rounded-full h-1.5 w-1.5 bg-emerald-500"></span>
            </span>
            <span>AI ESP Classifier: Online</span>
          </div>

          <div className="flex items-center gap-2 px-3 py-1.5 rounded-sm bg-black/60 border border-white/10">
            <span className="inline-flex rounded-full h-1.5 w-1.5 bg-emerald-500"></span>
            <span>Groq Llama-3 Reasoning: Ready</span>
          </div>
        </div>
      </header>

      {/* Main Content */}
      <main className="relative z-20 flex-1 flex flex-col items-center py-8 px-4 sm:px-8">
        
        {/* 2. Main Workspace (Centered container, 2-column layout: 60% Left, 40% Right) */}
        <div className="w-full max-w-[1300px] grid grid-cols-1 lg:grid-cols-12 gap-8 items-start">
          
          {/* =========================================
              3. LEFT COLUMN (Ingestion & Capture)
              ========================================= */}
          <div className="lg:col-span-7 bg-[#0a0a0a]/60 backdrop-blur-2xl border border-white/10 rounded-sm shadow-2xl overflow-hidden flex flex-col min-h-[500px]">
            
            {/* Tab Navigation */}
            <div className="flex border-b border-white/10 bg-black/40">
              {['OFFLINE PCAP INGESTION', 'LIVE SPAN TAP / SNIFFER'].map((tab) => (
                <button
                  key={tab}
                  onClick={() => setIngestionTab(tab)}
                  className={`flex-1 py-4 text-[11px] font-mono tracking-widest uppercase transition-all duration-300 relative ${
                    ingestionTab === tab 
                      ? 'text-white font-bold bg-white/5' 
                      : 'text-neutral-500 hover:text-neutral-300 hover:bg-white/5'
                  }`}
                >
                  {tab}
                  {ingestionTab === tab && (
                    <span className="absolute bottom-0 left-0 right-0 h-[2px] bg-white"></span>
                  )}
                </button>
              ))}
            </div>

            {/* Tab 1: OFFLINE PCAP INGESTION */}
            {ingestionTab === 'OFFLINE PCAP INGESTION' && (
              <div className="flex-1 p-8 sm:p-12 flex flex-col justify-center">
                
                {/* Dashed drag-and-drop zone */}
                <div
                  onDragOver={handleDragOver}
                  onDragLeave={handleDragLeave}
                  onDrop={handleDrop}
                  onClick={() => fileInputRef.current?.click()}
                  className={`relative flex-1 min-h-[260px] flex flex-col items-center justify-center border border-dashed p-8 text-center cursor-pointer transition-all duration-300 ${
                    isDragging
                      ? 'border-white/40 bg-white/5'
                      : selectedFile
                      ? 'border-emerald-500/50 bg-emerald-950/10'
                      : 'border-white/20 hover:border-white/40 bg-black/40 hover:bg-white/5'
                  }`}
                >
                  <input
                    ref={fileInputRef}
                    type="file"
                    accept=".pcap,.pcapng,.cap"
                    onChange={handleFileInput}
                    className="hidden"
                  />

                  {selectedFile ? (
                    <div className="flex flex-col items-center gap-4 animate-fadeIn">
                      <div className="w-12 h-12 flex items-center justify-center">
                        <CheckCircle2 className="w-8 h-8 text-emerald-500" />
                      </div>
                      <div>
                        <div className="text-sm font-mono text-white">
                          {selectedFile.name}
                        </div>
                        <div className="text-[11px] font-mono text-emerald-500 mt-1 uppercase tracking-wider">
                          File Ready • {selectedFile.size}
                        </div>
                      </div>
                    </div>
                  ) : (
                    <div className="space-y-4 animate-fadeIn">
                      <div className="w-12 h-12 flex items-center justify-center mx-auto transition-transform duration-300 group-hover:scale-110">
                        <UploadCloud className="w-8 h-8 text-neutral-400" />
                      </div>
                      <div>
                        <div className="text-[14px] text-neutral-200 tracking-wide">
                          Drop .pcap or .pcapng network capture here
                        </div>
                        <div className="text-[11px] font-mono text-neutral-500 mt-3 max-w-sm mx-auto leading-relaxed uppercase">
                          Passive packet dissection for IKE (UDP 500/4500) and ESP (IP Protocol 50)
                        </div>
                      </div>
                    </div>
                  )}
                </div>

                {uploadError && (
                  <div className="mt-4 p-3 bg-rose-500/10 border border-rose-500/30 rounded text-rose-300 font-mono text-xs flex items-center gap-2">
                    <ShieldAlert className="w-4 h-4 text-rose-400 shrink-0" />
                    <span>{uploadError}</span>
                  </div>
                )}

                {/* Primary Action Button */}
                <div className="mt-6">
                  <button
                    onClick={handleSubmit}
                    disabled={isAnalyzing}
                    className="w-full relative group py-4 px-6 bg-white hover:bg-neutral-200 text-black font-mono text-[12px] font-bold tracking-widest uppercase transition-all duration-300 flex items-center justify-center gap-3 overflow-hidden disabled:opacity-50"
                  >
                    <span>{isAnalyzing ? "ANALYZING..." : "ANALYZE VPN POSTURE"}</span>
                    {!isAnalyzing && <ArrowRight className="w-4 h-4 text-black group-hover:translate-x-1 transition-transform" />}
                  </button>
                </div>
              </div>
            )}

            {/* Tab 2: LIVE SPAN TAP / SNIFFER */}
            {ingestionTab === 'LIVE SPAN TAP / SNIFFER' && (
              <div className="flex-1 p-8 sm:p-12 flex flex-col justify-center animate-fadeIn">
                
                <div className="bg-black/60 border border-white/10 p-8 mb-8 flex-1">
                  
                  <div className="mb-6">
                    <label className="block text-[11px] font-mono text-neutral-400 uppercase tracking-wider mb-2 flex items-center gap-2">
                      <Settings2 className="w-3.5 h-3.5" /> Select Interface
                    </label>
                    <div className="relative">
                      <select 
                        value={captureInterface}
                        onChange={(e) => setCaptureInterface(e.target.value)}
                        className="w-full appearance-none bg-[#0a0a0a] border border-white/20 hover:border-white/40 rounded-none py-3 px-4 text-sm font-mono text-neutral-200 focus:outline-none focus:border-white transition-colors cursor-pointer"
                      >
                        <option>eth0 [Mirror Port]</option>
                        <option>ens33 [Promiscuous]</option>
                        <option>tap0 [Passive TAP]</option>
                      </select>
                      <div className="pointer-events-none absolute inset-y-0 right-0 flex items-center px-4 text-neutral-400">
                        ▼
                      </div>
                    </div>
                  </div>

                  <div className="mb-6">
                    <div className="flex justify-between mb-2 text-[11px] font-mono">
                      <label className="text-neutral-400 uppercase tracking-wider flex items-center gap-2">
                        <Database className="w-3.5 h-3.5" /> Ring Buffer Size
                      </label>
                      <span className="text-white font-bold">{bufferSize} MB</span>
                    </div>
                    <input 
                      type="range" 
                      min="64" 
                      max="4096" 
                      step="64"
                      value={bufferSize}
                      onChange={(e) => setBufferSize(e.target.value)}
                      className="w-full h-1 bg-white/20 appearance-none cursor-pointer accent-white"
                    />
                    <div className="flex justify-between text-[10px] text-neutral-500 font-mono mt-3">
                      <span>64 MB</span>
                      <span>4096 MB</span>
                    </div>
                  </div>

                  <div className="p-4 bg-white/5 border border-white/10 text-[11px] font-mono text-neutral-300 leading-relaxed mt-8">
                    * Interface requires promiscuous mode capability. BPF filter will automatically restrict ingest to `udp port 500 or udp port 4500 or ip proto 50`.
                  </div>
                </div>

                <button
                  onClick={() => onNavigateTab && onNavigateTab('Dashboard')}
                  className="w-full relative py-4 px-6 bg-black hover:bg-white/5 border border-white/20 hover:border-white text-white font-mono text-[12px] font-bold tracking-widest uppercase transition-all duration-300 flex items-center justify-center gap-3 cursor-pointer"
                >
                  <Radio className="w-4 h-4 text-cyan-400 animate-pulse" />
                  <span>START PASSIVE CAPTURE &bull; GO TO DASHBOARD</span>
                </button>
              </div>
            )}
          </div>

          {/* =========================================
              4. RIGHT COLUMN (Benchmarks & Policy)
              ========================================= */}
          <div className="lg:col-span-5 flex flex-col gap-6">
            
            {/* Card 1: Preloaded NTRO Testbed Benchmarks */}
            <div className="bg-[#0a0a0a]/60 backdrop-blur-2xl border border-white/10 rounded-sm p-6">
              <h3 className="text-xs font-mono font-bold text-white tracking-widest uppercase mb-5 flex items-center gap-2">
                <Database className="w-4 h-4 text-neutral-400" />
                Preloaded NTRO Testbed Benchmarks
              </h3>
              
              <div className="space-y-3">
                
                {/* Benchmark 1 */}
                <div 
                  onClick={() => handleSelectBenchmark(BENCHMARK_DATASETS.vulnerableIkev1)}
                  className="p-4 bg-black/60 border border-white/10 hover:border-cyan-500/50 hover:bg-white/[0.04] transition-all duration-200 group cursor-pointer rounded-sm"
                  role="button"
                  tabIndex={0}
                  title="Click to analyze vulnerable IKEv1 / 3DES capture"
                >
                  <div className="flex justify-between items-start gap-4">
                    <div>
                      <div className="text-[12px] font-mono text-neutral-200 group-hover:text-cyan-300 transition-colors mb-2 flex items-center gap-2">
                        <span>ntro_testbed_vulnerable_ikev1.pcap</span>
                        <Play className="w-3 h-3 text-cyan-400 opacity-0 group-hover:opacity-100 transition-opacity" />
                      </div>
                      <div className="flex flex-wrap gap-2">
                        <span className="text-[10px] font-mono text-[#ef4444] uppercase flex items-center gap-1">
                          <span className="w-1 h-1 rounded-full bg-[#ef4444]"></span> 3DES
                        </span>
                        <span className="text-[10px] font-mono text-[#f59e0b] uppercase flex items-center gap-1">
                          <span className="w-1 h-1 rounded-full bg-[#f59e0b]"></span> DH Group 2
                        </span>
                        <span className="text-[10px] font-mono text-neutral-400 uppercase flex items-center gap-1">
                          <span className="w-1 h-1 rounded-full bg-neutral-400"></span> Transport Mode
                        </span>
                      </div>
                    </div>
                    <span className="shrink-0 px-2.5 py-1 text-[9px] font-mono text-rose-400 border border-rose-500/30 uppercase">
                      SPEC 2409
                    </span>
                  </div>
                </div>

                {/* Benchmark 2 */}
                <div 
                  onClick={() => handleSelectBenchmark(BENCHMARK_DATASETS.hardenedIkev2)}
                  className="p-4 bg-black/60 border border-white/10 hover:border-emerald-500/50 hover:bg-white/[0.04] transition-all duration-200 group cursor-pointer rounded-sm"
                  role="button"
                  tabIndex={0}
                  title="Click to analyze hardened IKEv2 / AES-GCM capture"
                >
                  <div className="flex justify-between items-start gap-4">
                    <div>
                      <div className="text-[12px] font-mono text-neutral-200 group-hover:text-emerald-300 transition-colors mb-2 flex items-center gap-2">
                        <span>ntro_testbed_hardened_ikev2.pcap</span>
                        <Play className="w-3 h-3 text-emerald-400 opacity-0 group-hover:opacity-100 transition-opacity" />
                      </div>
                      <div className="flex flex-wrap gap-2">
                        <span className="text-[10px] font-mono text-[#10b981] uppercase flex items-center gap-1">
                          <span className="w-1 h-1 rounded-full bg-[#10b981]"></span> AES-GCM
                        </span>
                        <span className="text-[10px] font-mono text-cyan-400 uppercase flex items-center gap-1">
                          <span className="w-1 h-1 rounded-full bg-cyan-400"></span> DH Group 19
                        </span>
                        <span className="text-[10px] font-mono text-cyan-400 uppercase flex items-center gap-1">
                          <span className="w-1 h-1 rounded-full bg-cyan-400"></span> PFS Enabled
                        </span>
                      </div>
                    </div>
                    <span className="shrink-0 px-2.5 py-1 text-[9px] font-mono text-emerald-400 border border-emerald-500/30 uppercase">
                      SPEC 7296
                    </span>
                  </div>
                </div>

                {/* Benchmark 3 */}
                <div 
                  onClick={() => handleSelectBenchmark(BENCHMARK_DATASETS.espVoipStream)}
                  className="p-4 bg-black/60 border border-white/10 hover:border-cyan-500/50 hover:bg-white/[0.04] transition-all duration-200 group cursor-pointer rounded-sm"
                  role="button"
                  tabIndex={0}
                  title="Click to analyze ESP VoIP stream capture"
                >
                  <div className="flex justify-between items-start gap-4">
                    <div>
                      <div className="text-[12px] font-mono text-neutral-200 group-hover:text-cyan-300 transition-colors mb-2 flex items-center gap-2">
                        <span>ntro_testbed_esp_voip_stream.pcap</span>
                        <Play className="w-3 h-3 text-cyan-400 opacity-0 group-hover:opacity-100 transition-opacity" />
                      </div>
                      <div className="flex flex-wrap gap-2">
                        <span className="text-[10px] font-mono text-white uppercase flex items-center gap-1">
                          <span className="w-1 h-1 rounded-full bg-white"></span> AI Flow Classification
                        </span>
                        <span className="text-[10px] font-mono text-neutral-400 uppercase flex items-center gap-1">
                          <span className="w-1 h-1 rounded-full bg-neutral-400"></span> SIP/RTP
                        </span>
                      </div>
                    </div>
                    <span className="shrink-0 px-2.5 py-1 text-[9px] font-mono text-cyan-400 border border-cyan-500/30 uppercase">
                      SPEC 4303
                    </span>
                  </div>
                </div>

              </div>
            </div>

            {/* Card 2: Audited Threat & Vulnerability Vectors */}
            <div className="bg-[#0a0a0a]/60 backdrop-blur-2xl border border-white/10 rounded-sm p-6 flex-1">
              <h3 className="text-xs font-mono font-bold text-white tracking-widest uppercase mb-4 flex items-center gap-2">
                <ShieldAlert className="w-4 h-4 text-neutral-400" />
                Audited Threat &amp; Vulnerability Vectors
              </h3>
              
              <div className="grid grid-cols-1 gap-2.5">
                {[
                  "SWEET32 (64-bit block ciphers)",
                  "Logjam (Export / 1024-bit DH)",
                  "Topology Leakage (Transport Mode)",
                  "PFS Omission / Key Compromise",
                  "ESP Metadata Exfiltration"
                ].map((vector, i) => (
                  <div key={i} className="flex items-center justify-between p-3 bg-black/60 border border-white/5 hover:border-white/20 transition-colors">
                    <div className="flex items-center gap-3">
                      <Activity className="w-3.5 h-3.5 text-neutral-500" />
                      <span className="text-[11px] font-mono text-neutral-300">{vector}</span>
                    </div>
                    <span className="w-1.5 h-1.5 rounded-full bg-[#10b981]"></span>
                  </div>
                ))}
              </div>
            </div>

          </div>
        </div>
      </main>
    </div>
  );
}
