"use client";

import React, { useState, useEffect } from "react";
import { Shield, Cpu, FileSearch } from "lucide-react";



interface LoaderProps {
  progress: number;
}

type LoaderType = "radar" | "terminal" | "hexagon" | "stepped" | null;



const RadarLoader: React.FC<LoaderProps> = ({ progress }) => (
  <div className="fixed inset-0 bg-slate-950/90 flex flex-col items-center justify-center z-50 backdrop-blur-sm">
    <div className="relative w-48 h-48 flex items-center justify-center">
      <div className="absolute inset-0 border border-cyan-500/20 rounded-full"></div>
      <div className="absolute inset-8 border border-cyan-500/10 rounded-full"></div>

      <div className="absolute inset-0 rounded-full bg-gradient-to-tr from-cyan-500/30 to-transparent animate-spin [animation-duration:2s]"></div>

      <svg className="absolute inset-0 w-full h-full -rotate-90">
        <circle
          cx="96"
          cy="96"
          r="90"
          fill="none"
          stroke="currentColor"
          strokeWidth="2"
          strokeDasharray={565}
          strokeDashoffset={565 - (progress / 100) * 565}
          className="text-cyan-500 transition-all duration-500 ease-out"
        />
      </svg>

      <div className="flex flex-col items-center">
        <span className="text-4xl font-black text-white tabular-nums">
          {progress}%
        </span>
        <Shield className="w-6 h-6 text-cyan-400/50 mt-2" />
      </div>
    </div>

    <div className="mt-12 text-center">
      <h2 className="text-cyan-400 font-black tracking-widest uppercase text-xs">
        Deep Scanning Binary
      </h2>
      <p className="text-slate-500 text-[10px] mt-2 font-mono uppercase">
        Offset: 0x000{progress}AF2
      </p>
    </div>
  </div>
);



const TerminalLoader: React.FC<LoaderProps> = ({ progress }) => {
  const logs = [
    "> Initializing decompiler...",
    "> Extracting classes.dex...",
    "> Checking API signatures...",
    "> Analyzing permission requests...",
    "> Verifying certificate...",
    "> Detecting obfuscation layers...",
    "> Checking for malicious strings...",
    "> Finalizing report...",
  ];

  const currentLogIndex = Math.min(
    Math.floor((progress / 100) * logs.length),
    logs.length - 1,
  );

  return (
    <div className="fixed inset-0 bg-black flex flex-col items-center justify-center z-50 p-4">
      <div className="w-full max-w-md bg-slate-900 border border-slate-700 rounded-lg overflow-hidden shadow-2xl">
        <div className="bg-slate-800 px-4 py-2 flex items-center justify-between border-b border-slate-700">
          <span className="text-[10px] font-mono text-slate-500">
            root@analyzer:~
          </span>
        </div>

        <div className="p-5 font-mono text-[11px] space-y-2 h-48 overflow-hidden">
          {logs.slice(0, currentLogIndex + 1).map((log, i) => (
            <div
              key={i}
              className={
                i === currentLogIndex ? "text-cyan-400" : "text-slate-500"
              }
            >
              {log}
            </div>
          ))}
        </div>

        <div className="bg-slate-950 p-4 border-t border-slate-800">
          <div className="flex justify-between text-[10px] text-cyan-500 mb-2 font-bold">
            <span>ANALYSIS PROGRESS</span>
            <span>{progress}%</span>
          </div>

          <div className="h-1 w-full bg-slate-800 rounded-full overflow-hidden">
            <div
              className="h-full bg-cyan-500 transition-all duration-300 ease-linear"
              style={{ width: `${progress}%` }}
            />
          </div>
        </div>
      </div>
    </div>
  );
};



const HexagonLoader: React.FC<LoaderProps> = ({ progress }) => (
  <div className="fixed inset-0 bg-slate-950 flex flex-col items-center justify-center z-50">
    <div className="relative w-40 h-40 flex items-center justify-center">
      <svg
        className="absolute inset-0 w-full h-full animate-[spin_10s_linear_infinite]"
        viewBox="0 0 100 100"
      >
        <path
          d="M50 5 L89 27.5 L89 72.5 L50 95 L11 72.5 L11 27.5 Z"
          fill="none"
          stroke="#1e293b"
          strokeWidth="2"
        />

        <path
          d="M50 5 L89 27.5 L89 72.5 L50 95 L11 72.5 L11 27.5 Z"
          fill="none"
          stroke="#06b6d4"
          strokeWidth="3"
          strokeDasharray="300"
          strokeDashoffset={300 - (progress / 100) * 300}
          className="transition-all duration-500"
        />
      </svg>

      <div className="flex flex-col items-center">
        <span className="text-3xl font-black text-white">{progress}%</span>
        <Cpu className="w-5 h-5 text-cyan-500 mt-1 animate-pulse" />
      </div>
    </div>
  </div>
);



const SteppedLoader: React.FC<LoaderProps> = ({ progress }) => (
  <div className="fixed inset-0 bg-slate-900/60 backdrop-blur-md flex flex-col items-center justify-center z-50 p-6">
    <div className="bg-white rounded-3xl p-8 shadow-2xl flex flex-col items-center w-full max-w-xs">
      <div className="w-16 h-16 bg-indigo-50 rounded-2xl flex items-center justify-center mb-6">
        <FileSearch className="w-8 h-8 text-indigo-600 animate-bounce" />
      </div>

      <h3 className="text-slate-900 font-bold text-lg">Analyzing APK</h3>

      <div className="w-full mt-8">
        <div className="flex justify-between items-end mb-2">
          <span className="text-[10px] font-bold text-slate-400 uppercase">
            Progress
          </span>

          <span className="text-lg font-black text-indigo-600">
            {progress}%
          </span>
        </div>

        <div className="h-2 w-full bg-slate-100 rounded-full overflow-hidden">
          <div
            className="h-full bg-indigo-600 transition-all duration-500"
            style={{ width: `${progress}%` }}
          />
        </div>
      </div>
    </div>
  </div>
);



export default function App() {
  const [selected, setSelected] = useState<LoaderType>("radar");
  const [progress, setProgress] = useState<number>(0);

  useEffect(() => {
    setProgress(0);

    const interval = setInterval(() => {
      setProgress((prev) => (prev >= 100 ? 0 : prev + 1));
    }, 100);

    return () => clearInterval(interval);
  }, [selected]);

  return (
    <div className="min-h-screen bg-slate-100 flex flex-col items-center justify-center gap-6 p-4 text-center">
      <h1 className="font-bold text-slate-800 text-2xl">
        APK Analyzer Loaders
      </h1>

      <div className="flex flex-wrap justify-center gap-2">
        {["radar", "terminal", "hexagon", "stepped"].map((type) => (
          <button
            key={type}
            onClick={() => setSelected(type as LoaderType)}
            className={`px-6 py-2 rounded-full capitalize font-bold text-sm transition-all border ${
              selected === type
                ? "bg-slate-900 text-white border-slate-900"
                : "bg-white text-slate-600 border-slate-200"
            }`}
          >
            {type}
          </button>
        ))}
      </div>

      {selected === "radar" && <RadarLoader progress={progress} />}
      {selected === "terminal" && <TerminalLoader progress={progress} />}
      {selected === "hexagon" && <HexagonLoader progress={progress} />}
      {selected === "stepped" && <SteppedLoader progress={progress} />}
    </div>
  );
}
