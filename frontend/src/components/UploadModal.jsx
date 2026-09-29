import React, { useState, useRef } from 'react';
import { 
  X, 
  UploadCloud, 
  FileCode, 
  CheckCircle, 
  AlertTriangle, 
  ShieldAlert, 
  Cpu, 
  FolderArchive,
  ArrowRight,
  Sparkles
} from 'lucide-react';

export default function UploadModal({ isOpen, onClose, onUploadComplete }) {
  const [dragActive, setDragActive] = useState(false);
  const [selectedFile, setSelectedFile] = useState(null);
  const [isProcessing, setIsProcessing] = useState(false);
  const [processingStage, setProcessingStage] = useState('');
  const [progress, setProgress] = useState(0);
  const fileInputRef = useRef(null);

  if (!isOpen) return null;

  const handleDrag = (e) => {
    e.preventDefault();
    e.stopPropagation();
    if (e.type === "dragenter" || e.type === "dragover") {
      setDragActive(true);
    } else if (e.type === "dragleave") {
      setDragActive(false);
    }
  };

  const handleDrop = (e) => {
    e.preventDefault();
    e.stopPropagation();
    setDragActive(false);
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
    setSelectedFile({
      name: file.name,
      size: (file.size / (1024 * 1024)).toFixed(2) + ' MB'
    });
  };

  const runSimulation = (fileName, fileSize, isHardened = false) => {
    setIsProcessing(true);
    setProgress(15);
    setProcessingStage('Parsing PCAP frames & DPDK network metadata...');

    setTimeout(() => {
      setProgress(40);
      setProcessingStage('Reconstructing IKEv1 Phase 1 & Phase 2 Security Associations...');
    }, 450);

    setTimeout(() => {
      setProgress(75);
      setProcessingStage('Running ML Packet Length & IAT classifier on ESP payloads...');
    }, 950);

    setTimeout(() => {
      setProgress(95);
      setProcessingStage('Generating Groq LLaMA-3-70B cryptographic risk audit...');
    }, 1400);

    setTimeout(() => {
      setProgress(100);
      setIsProcessing(false);
      onUploadComplete({
        name: fileName,
        size: fileSize,
        isHardened
      });
      onClose();
    }, 1800);
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/60 backdrop-blur-sm animate-fadeIn">
      <div className="relative w-full max-w-xl rounded-xl bg-black/80 backdrop-blur-md border border-white/10 shadow-[0_0_40px_rgba(6,182,212,0.25)] p-6 overflow-hidden">
        {/* Accent corners */}
        <div className="absolute top-0 left-0 w-8 h-8 border-t-2 border-l-2 border-cyan-400"></div>
        <div className="absolute bottom-0 right-0 w-8 h-8 border-b-2 border-r-2 border-cyan-400"></div>

        {/* Modal Header */}
        <div className="flex items-center justify-between pb-3 border-b border-slate-800">
          <div className="flex items-center gap-2">
            <UploadCloud className="w-5 h-5 text-cyan-400" />
            <div>
              <h3 className="text-sm font-mono font-bold text-white tracking-wider uppercase">
                IPsec PCAP Network Ingestion
              </h3>
              <p className="text-[11px] font-mono text-slate-400">
                Supports .pcap, .pcapng, tcpdump, snoop raw captures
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

        {/* Processing State */}
        {isProcessing ? (
          <div className="py-10 text-center space-y-4">
            <div className="relative w-16 h-16 mx-auto">
              <div className="w-16 h-16 rounded-full border-4 border-cyan-500/20 border-t-cyan-400 animate-spin"></div>
              <Cpu className="w-6 h-6 text-cyan-400 absolute inset-0 m-auto" />
            </div>
            <div>
              <div className="text-sm font-mono font-bold text-cyan-300">
                {processingStage}
              </div>
              <div className="text-xs font-mono text-slate-500 mt-1">
                Progress: {progress}%
              </div>
            </div>
            <div className="w-full bg-slate-900 rounded-full h-2 overflow-hidden border border-slate-800">
              <div 
                className="bg-cyan-500 h-full rounded-full transition-all duration-300"
                style={{ width: `${progress}%` }}
              />
            </div>
          </div>
        ) : (
          <div className="space-y-4 mt-4">
            {/* Drag & Drop Box */}
            <div
              onDragEnter={handleDrag}
              onDragLeave={handleDrag}
              onDragOver={handleDrag}
              onDrop={handleDrop}
              onClick={() => fileInputRef.current?.click()}
              className={`border-2 border-dashed rounded-lg p-6 text-center cursor-pointer transition-all duration-200 ${
                dragActive 
                  ? 'border-cyan-400 bg-cyan-950/30' 
                  : 'border-slate-700 hover:border-cyan-500/60 bg-slate-950/60'
              }`}
            >
              <input 
                ref={fileInputRef}
                type="file" 
                accept=".pcap,.pcapng,.cap" 
                onChange={handleFileInput} 
                className="hidden" 
              />
              <UploadCloud className="w-10 h-10 text-cyan-400/80 mx-auto mb-2 animate-bounce" />
              <div className="text-xs font-mono text-slate-300 font-semibold">
                Drop your raw .pcap or .pcapng file here
              </div>
              <div className="text-[11px] font-mono text-slate-500 mt-1">
                or click to browse local filesystem (Max 2.0 GB)
              </div>
            </div>

            {selectedFile && (
              <div className="p-3 rounded bg-slate-950 border border-cyan-500/40 flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <FileCode className="w-4 h-4 text-cyan-400" />
                  <div>
                    <div className="text-xs font-mono font-bold text-slate-200">{selectedFile.name}</div>
                    <div className="text-[10px] font-mono text-slate-500">{selectedFile.size}</div>
                  </div>
                </div>
                <button
                  onClick={() => runSimulation(selectedFile.name, selectedFile.size)}
                  className="px-3 py-1.5 rounded bg-cyan-600 hover:bg-cyan-500 text-black font-mono font-bold text-xs"
                >
                  AUDIT FILE
                </button>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
