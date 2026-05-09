export interface AnalysisResult {
  verdict: string;
  label: string;
  app_type: string;

  explicit_permissions: string[];
  implicit_permissions: string[];
  excessive_permissions: string[];

  model_scores: Record<string, number>;
  average_score: number;
  threat_score: number;

  top_risky_permissions: [string, number][];

  charts: {
    model_scores: string;
    permission_pie: string;
    risk_meter: string;
  };

  feature_selection: {
    info_gain: string;
    relief_f: string;
    borda_count: string;
  };

  
  ai_analysis?: string;
}
