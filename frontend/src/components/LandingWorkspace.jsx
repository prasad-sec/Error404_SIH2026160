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
      <main className="relative z-20 flex-1 flex flex-col items-center justify-center py-12 px-4 sm:px-8 min-h-[500px]">
        <div className="w-full max-w-3xl flex flex-col items-center">
          
          {/* Main Full-Width Dropzone */}
          <div
            onDragOver={handleDragOver}
            onDragLeave={handleDragLeave}
            onDrop={handleDrop}
            onClick={() => fileInputRef.current?.click()}
            className={`w-full relative flex flex-col items-center justify-center min-h-[320px] rounded-2xl border-2 border-dashed p-10 text-center cursor-pointer transition-all duration-300 backdrop-blur-xl ${
              isDragging
                ? 'border-cyan-400 bg-cyan-950/20'
                : selectedFile
                ? 'border-emerald-500/50 bg-emerald-950/10'
                : 'border-white/20 hover:border-white/40 bg-white/5 hover:bg-white/10'
            }`}
          >
            <input
              ref={fileInputRef}
              type="file"
              accept=".pcap,.pcapng,.cap"
              onChange={handleFileInput}
              className="hidden"
            />

            {isAnalyzing ? (
              <div className="flex flex-col items-center gap-6 animate-pulse">
                <div className="relative w-16 h-16 flex items-center justify-center">
                  <div className="absolute inset-0 border-2 border-cyan-500/30 rounded-full animate-ping"></div>
                  <div className="absolute inset-2 border-2 border-cyan-400 border-t-transparent rounded-full animate-spin"></div>
                  <Activity className="w-6 h-6 text-cyan-400" />
                </div>
                <div className="text-sm font-mono text-cyan-300 font-bold tracking-widest uppercase">
                  DISSECTING ENCRYPTED SAs...
                </div>
              </div>
            ) : selectedFile ? (
              <div className="flex flex-col items-center gap-4 animate-fadeIn">
                <div className="w-16 h-16 rounded-full bg-emerald-500/20 flex items-center justify-center mb-2">
                  <CheckCircle2 className="w-8 h-8 text-emerald-500" />
                </div>
                <div>
                  <div className="text-base font-mono font-bold text-white tracking-wide">
                    {selectedFile.name}
                  </div>
                  <div className="text-xs font-mono text-emerald-400 mt-2 uppercase tracking-widest">
                    File Ready • {selectedFile.size}
                  </div>
                </div>
              </div>
            ) : (
              <div className="flex flex-col items-center gap-5 animate-fadeIn">
                <div className="w-20 h-20 rounded-full bg-white/5 flex items-center justify-center transition-transform duration-300 group-hover:scale-110 mb-2">
                  <UploadCloud className="w-10 h-10 text-neutral-400" />
                </div>
                <div>
                  <div className="text-lg font-bold text-white tracking-wide">
                    Drag &amp; drop .pcap / .pcapng forensic trace
                  </div>
                  <div className="text-xs font-mono text-neutral-500 mt-3 max-w-md mx-auto leading-relaxed uppercase tracking-wider">
                    Or click to browse and select a file for passive IPsec dissection
                  </div>
                </div>
              </div>
            )}
          </div>

          {uploadError && (
            <div className="mt-6 w-full p-4 bg-rose-500/10 border border-rose-500/30 rounded-lg text-rose-300 font-mono text-sm flex items-center gap-3">
              <ShieldAlert className="w-5 h-5 text-rose-400 shrink-0" />
              <span>{uploadError}</span>
            </div>
          )}

          {/* Primary Action Button */}
          {!isAnalyzing && (
            <button
              onClick={handleSubmit}
              disabled={!fileObj}
              className={`mt-8 w-full relative group py-5 px-8 rounded-xl font-mono text-[13px] font-bold tracking-[0.2em] uppercase transition-all duration-300 flex items-center justify-center gap-4 overflow-hidden shadow-2xl ${
                fileObj 
                  ? 'bg-cyan-500 hover:bg-cyan-400 text-black shadow-cyan-500/20' 
                  : 'bg-white/5 text-neutral-500 border border-white/10 cursor-not-allowed'
              }`}
            >
              <span>ANALYZE PCAP TRACE</span>
              {fileObj && <ArrowRight className="w-5 h-5 group-hover:translate-x-1.5 transition-transform" />}
            </button>
          )}

          {/* Quick-Test Benchmark Chips */}
          <div className="mt-6 flex flex-wrap items-center justify-center gap-3">
            <span className="text-[11px] font-mono uppercase tracking-wider text-slate-500">
              Quick Benchmarks:
            </span>
            <button
              onClick={() => {
                const sampleVulnerable = {
                  name: "ntro_vulnerable_ikev1.pcap",
                  stats: { packets: 1420, bytes: 4821000, flows: 4 },
                  flows: [{}, {}, {}, {}],
                  threats: [
                    { title: "CVE-2016-2183 (SWEET32)", severity: "critical" },
                    { title: "CVE-2015-4000 (Logjam)", severity: "high" }
                  ],
                  posture: {
                    score: 38,
                    grade: "FAIL",
                    ikeVersion: { value: "IKEv1 (RFC 2409)", status: "critical" },
                    encryption: { value: "3DES-CBC", status: "critical" },
                    integrity: { value: "HMAC-MD5-96", status: "critical" },
                    dhGroup: { value: "Group 2 (1024-bit MODP)", status: "critical" }
                  }
                };
                setAnalysisResult(sampleVulnerable);
                if (onBeginInvestigation) onBeginInvestigation(sampleVulnerable);
              }}
              className="px-3 py-1.5 rounded-lg bg-rose-500/10 hover:bg-rose-500/20 border border-rose-500/30 text-rose-300 text-xs font-mono transition-colors cursor-pointer"
            >
              [ Sample: Vulnerable IKEv1 ]
            </button>
            <button
              onClick={() => {
                const sampleHardened = {
                  name: "ntro_hardened_ikev2.pcap",
                  stats: { packets: 3840, bytes: 14820000, flows: 6 },
                  flows: [{}, {}, {}, {}, {}, {}],
                  threats: [],
                  posture: {
                    score: 96,
                    grade: "PASS",
                    ikeVersion: { value: "IKEv2 (RFC 7296)", status: "secure" },
                    encryption: { value: "AES-256-GCM", status: "secure" },
                    integrity: { value: "HMAC-SHA384-192", status: "secure" },
                    dhGroup: { value: "Group 19 (ECP-256)", status: "secure" }
                  }
                };
                setAnalysisResult(sampleHardened);
                if (onBeginInvestigation) onBeginInvestigation(sampleHardened);
              }}
              className="px-3 py-1.5 rounded-lg bg-cyan-500/10 hover:bg-cyan-500/20 border border-cyan-500/30 text-cyan-300 text-xs font-mono transition-colors cursor-pointer"
            >
              [ Sample: Hardened IKEv2 ]
            </button>
            <button
              onClick={() => {
                const sampleNonIpsec = {
                  status: "NO_IPSEC_TRAFFIC",
                  name: "plaintext_web_traffic.pcap",
                  filename: "plaintext_web_traffic.pcap",
                  total_packets: 842,
                  esp_flows: 0,
                  score: null,
                  grade: "N/A",
                  posture: null,
                  threats: [],
                  ai_remediation: null,
                  stats: { packets: 842, bytes: 1250000, flows: 0, sessions: 0 },
                  flows: []
                };
                setAnalysisResult(sampleNonIpsec);
                if (onBeginInvestigation) onBeginInvestigation(sampleNonIpsec);
              }}
              className="px-3 py-1.5 rounded-lg bg-amber-500/10 hover:bg-amber-500/20 border border-amber-500/30 text-amber-300 text-xs font-mono transition-colors cursor-pointer"
            >
              [ Sample: Non-IPsec HTTP/DNS ]
            </button>
          </div>


        </div>
      </main>
    </div>
  );
}
