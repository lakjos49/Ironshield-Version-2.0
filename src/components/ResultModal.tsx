"use client";
import { Sparkles } from "lucide-react";
import { Download } from "lucide-react";
import { AnalysisResult } from "@/types/analysis";
import Gauge from "./Gauge";
import RiskyPermissions from "./RiskyPermissions";
import { downloadReport } from "@/lib/api";

interface Props {
  result: AnalysisResult;
  onClose: () => void;
}

export default function ResultModal({ result, onClose }: Props) {
  const threat = Math.round(result.threat_score * 100);
  const label = result.label?.toLowerCase();

  // Color logic
  let colorClass = "text-red-400";
  let overlayBlink = "animate-dangerBlink";

  if (label === "very safe") {
    colorClass = "text-emerald-400";
    overlayBlink = "animate-safeBlink";
  } else if (label === "safe") {
    colorClass = "text-green-400";
    overlayBlink = "animate-safeBlink";
  } else if (label === "medium risk") {
    colorClass = "text-yellow-400";
    overlayBlink = "animate-warningBlink";
  } else if (label === "high risk") {
    colorClass = "text-orange-400";
    overlayBlink = "animate-dangerBlink";
  } else if (label === "malicious") {
    colorClass = "text-red-500";
    overlayBlink = "animate-dangerBlink";
  }

  const handleDownload = async () => {
    const blob = await downloadReport(result);
    const url = window.URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "apk_analysis_report.pdf";
    a.click();
  };

  return (
    <div className="fixed inset-0 flex justify-center items-center z-50">
      {/* Blinking background */}
      <div className={`absolute inset-0 ${overlayBlink}`} />

      {/* Dark overlay */}
      <div className="absolute inset-0 bg-black/70" onClick={onClose} />

      {/* Modal */}
      <div className="bg-zinc-900 p-6 rounded-xl w-[900px] max-h-[90vh] overflow-y-auto relative z-10 border border-white/10">
        {/* Close Button */}
        <button
          onClick={onClose}
          className="absolute right-4 top-2 text-2xl text-zinc-400 hover:text-white"
        >
          ×
        </button>

        {/* Verdict */}
        <h2 className={`text-2xl mb-4 font-bold ${colorClass}`}>
          {result.verdict}
        </h2>

        <div className="flex gap-4 mb-4">
          <p>
            <b>Risk Label:</b>{" "}
            <span className={colorClass}>{result.label.toUpperCase()}</span>
          </p>
          <p>
            <b>App Type:</b> {result.app_type}
          </p>
        </div>

        {/* Threat Gauge */}
        <div className="my-6 flex justify-center">
          <Gauge score={threat} />
        </div>

        {/* Model Scores */}
        <h3 className="mt-4 text-lg font-bold text-cyan-400">
          Model Confidence Scores
        </h3>

        <div className="space-y-2 mt-3">
          {Object.entries(result.model_scores).map(([model, score]) => (
            <div key={model} className="flex items-center gap-3">
              <span className="w-40 text-sm">{model}</span>

              <div className="flex-1 bg-zinc-700 h-2 rounded">
                <div
                  className="bg-cyan-400 h-2 rounded"
                  style={{ width: `${score * 100}%` }}
                />
              </div>

              <span className="text-xs">{(score * 100).toFixed(1)}%</span>
            </div>
          ))}
        </div>

        {/* Permissions */}
        <div className="grid grid-cols-2 gap-6 mt-8">
          <div>
            <h3 className="font-bold text-cyan-400 mb-2">
              Explicit Permissions
            </h3>
            <ul className="text-sm space-y-1">
              {result.explicit_permissions.map((p) => (
                <li key={p} className="bg-zinc-800 px-2 py-1 rounded">
                  {p}
                </li>
              ))}
            </ul>
          </div>

          <div>
            <h3 className="font-bold text-cyan-400 mb-2">
              Implicit Permissions
            </h3>
            <ul className="text-sm space-y-1">
              {result.implicit_permissions.map((p) => (
                <li key={p} className="bg-zinc-800 px-2 py-1 rounded">
                  {p}
                </li>
              ))}
            </ul>
          </div>
        </div>

        
        <div className="mt-6">
          <h3 className="font-bold text-red-400 mb-2">Excessive Permissions</h3>

          <ul className="text-sm space-y-1">
            {result.excessive_permissions.map((p) => (
              <li key={p} className="bg-red-900/40 px-2 py-1 rounded">
                {p}
              </li>
            ))}
          </ul>
        </div>

        
        <h3 className="mt-8 text-lg font-bold">Top Risky Permissions</h3>

        <RiskyPermissions items={result.top_risky_permissions} />

        
        <h3 className="mt-8 font-bold">Charts</h3>

        <img
          src={`data:image/png;base64,${result.charts.model_scores}`}
          className="w-full mt-3"
        />

        <img
          src={`data:image/png;base64,${result.charts.permission_pie}`}
          className="w-full mt-3"
        />

        <img
          src={`data:image/png;base64,${result.charts.risk_meter}`}
          className="w-full mt-3"
        />
        
        <div className="mt-10 relative group">
          
          <div className="flex items-center gap-3 mb-4">
            <div className="p-2 bg-cyan-500/10 rounded-xl border border-cyan-500/20 shadow-[0_0_15px_rgba(6,182,212,0.15)]">
              <Sparkles className="w-5 h-5 text-cyan-400" />
            </div>
            <h3 className="font-black text-transparent bg-clip-text bg-gradient-to-r from-cyan-400 to-blue-500 text-xl tracking-wide">
              AI Security Insight
            </h3>
          </div>

          
          <div className="relative bg-slate-900/80 backdrop-blur-xl border border-slate-700/50 rounded-2xl p-6 md:p-8 shadow-[0_8px_30px_rgb(0,0,0,0.4)] overflow-hidden transition-all duration-500 hover:border-cyan-500/30">
            
            <div className="absolute -top-10 -right-10 w-40 h-40 bg-blue-500/10 blur-[50px] rounded-full pointer-events-none" />
            <div className="absolute -bottom-10 -left-10 w-40 h-40 bg-cyan-500/10 blur-[50px] rounded-full pointer-events-none" />

            
            <div className="absolute left-0 top-0 bottom-0 w-[2px] bg-gradient-to-b from-cyan-500/50 via-blue-500/50 to-transparent" />

            <div className="relative z-10">
              {result.ai_analysis ? (
                <p className="text-slate-300 leading-relaxed text-sm md:text-base font-medium whitespace-pre-line">
                  {result.ai_analysis}
                </p>
              ) : (
                
                <div className="flex items-center gap-4 py-2">
                  <div className="relative flex h-3 w-3">
                    <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-cyan-400 opacity-75"></span>
                    <span className="relative inline-flex rounded-full h-3 w-3 bg-cyan-500"></span>
                  </div>
                  <p className="text-cyan-500/80 font-semibold tracking-widest uppercase text-xs animate-pulse">
                    Synthesizing Threat Intelligence...
                  </p>
                </div>
              )}
            </div>
          </div>
        </div>

        
        <button
          onClick={handleDownload}
          className="group relative inline-flex items-center justify-center gap-3 px-8 py-3.5 bg-gradient-to-r from-cyan-500 to-blue-500 text-slate-950 rounded-xl font-black text-sm uppercase tracking-[0.15em] overflow-hidden transition-all duration-300 hover:scale-[1.02] active:scale-[0.98] shadow-[0_0_20px_rgba(6,182,212,0.3)] hover:shadow-[0_0_30px_rgba(6,182,212,0.5)]"
        >
          {/* Animated Gloss Sweep */}
          <div className="absolute inset-0 -translate-x-[150%] skew-x-[30deg] group-hover:translate-x-[150%] bg-gradient-to-r from-transparent via-white/40 to-transparent transition-transform duration-1000 ease-in-out pointer-events-none" />

          {/* Icon */}
          <Download
            size={14}
            className="relative z-10 transition-transform duration-300 group-hover:translate-y-1"
          />

          <span className="relative z-10">Download PDF Report</span>
        </button>
      </div>
    </div>
  );
}
