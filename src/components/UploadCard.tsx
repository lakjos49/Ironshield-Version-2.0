"use client";

import React, { useState, useRef } from "react";
import {
  UploadCloud,
  FileCode,
  ShieldAlert,
  X,
  Search,
  Lock,
  Link,
} from "lucide-react";

interface UploadCardProps {
  onAnalyzeFile: (file: File) => void;
  onAnalyzeUrl: (url: string) => void;
}

export default function UploadCard({
  onAnalyzeFile,
  onAnalyzeUrl,
}: UploadCardProps) {
  const [file, setFile] = useState<File | null>(null);
  const [url, setUrl] = useState("");
  const [isDragging, setIsDragging] = useState(false);

  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const handleFileChange = (selectedFile?: File) => {
    if (!selectedFile) return;

    if (selectedFile.name.toLowerCase().endsWith(".apk")) {
      setFile(selectedFile);
      setUrl(""); // clear URL if file selected
    } else {
      console.warn("Invalid file type. Please upload an .apk file.");
    }
  };

  const onDrop = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setIsDragging(false);

    const droppedFile = e.dataTransfer.files?.[0];
    handleFileChange(droppedFile);
  };

  const handleSubmit = (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();

    if (file) {
      onAnalyzeFile(file);
    } else if (url) {
      onAnalyzeUrl(url);
    }
  };

  return (
    <form
      onSubmit={handleSubmit}
      className="relative bg-slate-900/80 backdrop-blur-xl border border-slate-700/50 p-8 rounded-3xl shadow-[0_8px_30px_rgb(0,0,0,0.5)] w-full max-w-[450px] overflow-hidden"
    >
      {/* Ambient Background Glows */}
      <div className="absolute -top-24 -left-24 w-64 h-64 bg-cyan-500/20 blur-[100px] rounded-full pointer-events-none" />
      <div className="absolute -bottom-24 -right-24 w-64 h-64 bg-blue-500/10 blur-[100px] rounded-full pointer-events-none" />

      <div className="relative z-10 text-center mb-8">
        <div className="inline-flex items-center justify-center w-16 h-16 bg-gradient-to-b from-slate-800 to-slate-900 rounded-2xl mb-5 border border-slate-700 shadow-lg relative group">
          <div className="absolute inset-0 bg-cyan-500/20 blur-md rounded-2xl opacity-0 group-hover:opacity-100 transition-opacity duration-500" />
          <ShieldAlert className="text-cyan-400 w-8 h-8 relative z-10" />
        </div>

        <h1 className="text-3xl font-black text-white tracking-tight">
          APK{" "}
          <span className="text-transparent bg-clip-text bg-gradient-to-r from-cyan-400 to-blue-500">
            Guardian
          </span>
        </h1>

        <p className="text-slate-400 text-[10px] uppercase tracking-[0.3em] mt-2 font-bold">
          Malware Analysis Engine
        </p>
      </div>

      {/* APK Upload */}
      <div
        onDragOver={(e) => {
          e.preventDefault();
          setIsDragging(true);
        }}
        onDragLeave={() => setIsDragging(false)}
        onDrop={onDrop}
        onClick={() => fileInputRef.current?.click()}
        className={`relative group cursor-pointer border-2 border-dashed rounded-2xl p-8 transition-all duration-300 flex flex-col items-center justify-center min-h-[160px]
        ${
          isDragging
            ? "border-cyan-400 bg-cyan-400/10 scale-[1.02]"
            : "border-slate-700 hover:border-cyan-500/50 bg-slate-950/50 hover:bg-slate-900/50"
        }
        ${file ? "border-emerald-500/50 bg-emerald-500/10 hover:border-emerald-400" : ""}
        `}
      >
        <input
          type="file"
          ref={fileInputRef}
          className="hidden"
          accept=".apk"
          onChange={(e) => handleFileChange(e.target.files?.[0])}
        />

        {!file ? (
          <>
            <div className="bg-slate-800/50 p-3 rounded-full mb-3 group-hover:scale-110 group-hover:text-cyan-400 transition-all duration-300">
              <UploadCloud className="w-8 h-8 text-slate-400 group-hover:text-cyan-400 transition-colors" />
            </div>
            <p className="text-sm font-medium text-slate-300">
              <span className="text-cyan-400 font-semibold">
                Click to upload
              </span>{" "}
              or drag and drop
            </p>
            <p className="text-xs text-slate-500 mt-2 font-medium">
              Maximum file size: 1 GB
            </p>
          </>
        ) : (
          <div className="flex flex-col items-center animate-in fade-in zoom-in duration-300">
            <div className="bg-emerald-500/20 p-3 rounded-full mb-3">
              <FileCode className="w-8 h-8 text-emerald-400" />
            </div>
            <p className="text-sm font-bold text-emerald-400 truncate max-w-[220px]">
              {file.name}
            </p>
            <button
              type="button"
              onClick={(e) => {
                e.stopPropagation();
                setFile(null);
              }}
              className="mt-4 px-4 py-1.5 rounded-full bg-slate-900/80 border border-slate-700 text-xs text-slate-400 hover:text-red-400 hover:border-red-500/50 hover:bg-red-500/10 transition-all flex items-center gap-1.5 uppercase font-bold"
            >
              <X size={12} /> Remove File
            </button>
          </div>
        )}
      </div>

      {/* Divider */}
      <div className="flex items-center gap-4 my-6">
        <div className="h-[1px] bg-slate-800 flex-1" />
        <span className="text-[10px] text-slate-500 font-bold uppercase tracking-widest">
          Or
        </span>
        <div className="h-[1px] bg-slate-800 flex-1" />
      </div>

      {/* URL Input */}
      <div className="relative group">
        <div className="absolute inset-0 bg-cyan-500/20 blur-md rounded-xl opacity-0 group-focus-within:opacity-100 transition-opacity duration-300" />
        <div className="relative flex items-center gap-3 bg-slate-950/80 border border-slate-700 focus-within:border-cyan-500 rounded-xl px-4 py-3.5 transition-colors">
          <Link
            size={18}
            className="text-slate-400 group-focus-within:text-cyan-400 transition-colors"
          />
          <input
            type="text"
            placeholder="Paste Play Store URL..."
            value={url}
            onChange={(e) => {
              setUrl(e.target.value);
              setFile(null);
            }}
            className="bg-transparent outline-none text-sm text-slate-200 placeholder:text-slate-600 w-full font-medium"
          />
        </div>
      </div>

      {/* Submit */}
      <button
        type="submit"
        disabled={!file && !url}
        className={`mt-8 w-full py-4 rounded-xl font-black text-sm uppercase tracking-[0.15em] transition-all duration-300 flex items-center justify-center gap-2
        ${
          file || url
            ? "bg-gradient-to-r from-cyan-500 to-blue-500 text-slate-950 hover:scale-[1.02] hover:shadow-[0_0_20px_rgba(6,182,212,0.4)] active:scale-[0.98]"
            : "bg-slate-800/50 text-slate-500 cursor-not-allowed border border-slate-700/50"
        }
        `}
      >
        Initialize Scan
      </button>

      {/* Footer Badges */}
      <div className="mt-6 flex items-center justify-center gap-4 text-[10px] text-slate-500 font-bold uppercase tracking-widest">
        <div className="flex items-center gap-1.5">
          <Lock size={12} className="text-slate-400" /> Secure
        </div>
        <div className="w-1 h-1 bg-slate-700 rounded-full" />
        <div className="flex items-center gap-1.5">
          <Search size={12} className="text-slate-400" /> Forensic
        </div>
      </div>
    </form>
  );
}
