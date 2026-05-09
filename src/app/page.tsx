"use client";

import { useState } from "react";
import { analyzeAPK, analyzeURL } from "@/lib/api";
import { AnalysisResult } from "@/types/analysis";

import UploadCard from "@/components/UploadCard";
import Loader from "@/components/Loader";
import ResultModal from "@/components/ResultModal";
import Header from "@/components/Header";

export default function Home() {
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<AnalysisResult | null>(null);

  // APK upload analysis
  const handleAnalyzeFile = async (file: File) => {
    setLoading(true);

    try {
      const data = await analyzeAPK(file);
      setResult(data);
    } catch (error) {
      console.error(error);
      alert("APK Analysis failed.");
    } finally {
      setLoading(false);
    }
  };

  // URL analysis
  const handleAnalyzeUrl = async (url: string) => {
    setLoading(true);

    try {
      const data = await analyzeURL(url);
      setResult(data);
    } catch (error) {
      console.error(error);
      alert("URL Analysis failed.");
    } finally {
      setLoading(false);
    }
  };

  return (
    <main className="min-h-screen bg-slate-950 flex items-center justify-center">
      {/* Fixed top banner */}
      <div className="fixed top-0 left-0 w-full z-50">
        <Header />
      </div>

      {/* Upload card */}
      <UploadCard
        onAnalyzeFile={handleAnalyzeFile}
        onAnalyzeUrl={handleAnalyzeUrl}
      />

      {loading && <Loader />}

      {result && (
        <ResultModal result={result} onClose={() => setResult(null)} />
      )}
    </main>
  );
}
