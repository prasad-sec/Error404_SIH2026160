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

  const [showReport, setShowReport] = useState(false);

  // Conditional Rendering: If analysisResult and showReport
  if (analysisResult && showReport) {
    return (
      <div className="w-full relative z-10 animate-fadeIn">
        <ForensicReportView 
          data={analysisResult} 
          onClose={() => setShowReport(false)}
          onReset={() => {
            setAnalysisResult(null);
            setSelectedFile(null);
            setFileObj(null);
            setShowReport(false);
          }}
          onNavigateTab={onNavigateTab}
        />
      </div>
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
      {/* Main Forensic Dropzone */}
      <main className="relative z-20 flex-1 flex flex-col items-center justify-center py-16 px-4 sm:px-8 min-h-[calc(100vh-6rem)]">
        <div className="w-full max-w-3xl flex flex-col items-center">
          
          {/* Main Full-Width Dropzone */}
          <div
            onDragOver={handleDragOver}
            onDragLeave={handleDragLeave}
            onDrop={handleDrop}
            onClick={() => fileInputRef.current?.click()}
            className={`w-full relative flex flex-col items-center justify-center min-h-[320px] rounded-2xl border-2 border-dashed p-10 text-center cursor-pointer transition-all duration-300 backdrop-blur-md ${
              isDragging
                ? 'border-cyan-400 bg-cyan-950/30'
                : selectedFile
                ? 'border-emerald-500/50 bg-emerald-950/20'
                : 'border-white/15 hover:border-cyan-400/40 bg-black/60 hover:bg-black/70'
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
          {!isAnalyzing && !analysisResult && (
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

          {/* Audit Report Button after analysis */}
          {analysisResult && !isAnalyzing && (
            <div className="mt-8 flex flex-col items-center gap-4">
              <div className="px-4 py-2 rounded-lg bg-emerald-500/10 border border-emerald-500/30 text-emerald-300 text-sm font-mono flex flex-col items-center gap-1">
                <span>Analysis Complete: {analysisResult.stats?.packets || analysisResult.total_packets} packets processed</span>
                <span>IPsec ESP Flows: {analysisResult.stats?.flows || analysisResult.esp_flows || 0}</span>
              </div>
              
              {(analysisResult.stats?.flows > 0 || analysisResult.esp_flows > 0) ? (
                <button
                  onClick={() => setShowReport(true)}
                  className="w-full relative group py-5 px-8 rounded-xl font-mono text-[13px] font-bold tracking-[0.2em] uppercase transition-all duration-300 flex items-center justify-center gap-4 overflow-hidden shadow-2xl bg-cyan-500 hover:bg-cyan-400 text-black shadow-cyan-500/20"
                >
                  <span>GENERATE AUDIT REPORT</span>
                  <ArrowRight className="w-5 h-5 group-hover:translate-x-1.5 transition-transform" />
                </button>
              ) : (
                <div className="px-6 py-3 rounded-xl border border-amber-500/30 bg-amber-500/10 text-amber-300 font-mono text-xs text-center">
                  NO IPSEC TRAFFIC DETECTED - AUDIT REPORT UNAVAILABLE
                </div>
              )}
              
              <button
                onClick={() => {
                  setAnalysisResult(null);
                  setSelectedFile(null);
                  setFileObj(null);
                }}
                className="mt-2 text-xs font-mono text-slate-400 hover:text-white transition-colors"
              >
                Upload Different File
              </button>
            </div>
          )}
        </div>
      </main>
    </div>
  );
}
