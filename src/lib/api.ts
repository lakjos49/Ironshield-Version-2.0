import { AnalysisResult } from "@/types/analysis";

const API_BASE = "http://127.0.0.1:5000";

export async function analyzeAPK(file: File): Promise<AnalysisResult> {
  const formData = new FormData();
  formData.append("apkFile", file);

  const res = await fetch(`${API_BASE}/analyze`, {
    method: "POST",
    body: formData,
  });

  if (!res.ok) {
    throw new Error("Analysis failed");
  }

  return res.json();
}

export async function analyzeURL(url: string): Promise<AnalysisResult> {
  const formData = new FormData();
  formData.append("playStoreUrl", url);

  const res = await fetch(`${API_BASE}/analyze`, {
    method: "POST",
    body: formData,
  });

  if (!res.ok) {
    throw new Error("URL analysis failed");
  }

  return res.json();
}

export async function downloadReport(payload: any) {
  const res = await fetch(`${API_BASE}/download_report`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
    },
    body: JSON.stringify(payload),
  });

  if (!res.ok) {
    throw new Error("Report generation failed");
  }

  return res.blob();
}
