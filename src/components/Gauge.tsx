import React from "react";

const getGaugeColor = (score: number, isDangerous: boolean): string => {
  if (isDangerous) return "#180202";

  if (score < 20) return "#22c55e"; // green
  if (score < 40) return "#84cc16"; // lime
  if (score < 60) return "#eab308"; // yellow
  if (score < 80) return "#f97316"; // orange
  return "#ef4444"; // red
};

const getRiskLevel = (score: number, isDangerous: boolean) => {
  if (isDangerous) {
    return { label: "Malicious App", color: "text-red-500" };
  }

  if (score <= 20) return { label: "Very Safe", color: "text-green-400" };
  if (score <= 40) return { label: "Safe", color: "text-lime-400" };
  if (score <= 60) return { label: "Suspicious", color: "text-yellow-400" };
  if (score <= 80) return { label: "Risky", color: "text-orange-400" };

  return { label: "Dangerous", color: "text-red-400" };
};

interface GaugeProps {
  score: number;
  label?: string;
  verdictLabel?: string;
}

const Gauge = ({
  score = 0,
  label = "Security Score",
  verdictLabel = "safe",
}: GaugeProps) => {
  const isDangerous = verdictLabel === "dangerous";

  // Animated score
  const [animatedScore, setAnimatedScore] = React.useState(0);

  React.useEffect(() => {
    let start = 0;
    const duration = 800;
    const stepTime = 15;
    const steps = duration / stepTime;
    const increment = score / steps;

    const timer = setInterval(() => {
      start += increment;
      if (start >= score) {
        start = score;
        clearInterval(timer);
      }
      setAnimatedScore(Math.round(start));
    }, stepTime);

    return () => clearInterval(timer);
  }, [score]);

  const radius = 80;
  const strokeWidth = 12;
  const innerRadius = radius - strokeWidth / 2;

  const circumference = innerRadius * Math.PI;
  const strokeDashoffset =
    circumference - (animatedScore / 100) * circumference;

  const risk = getRiskLevel(score, isDangerous);
  const activeColor = getGaugeColor(score, isDangerous);

  return (
    <div className="flex flex-col items-center justify-center p-6 bg-slate-900 rounded-2xl border border-slate-800 shadow-xl w-full max-w-[280px]">
      <h3 className="text-slate-400 text-[10px] font-bold uppercase tracking-[0.2em] mb-2">
        {label}
      </h3>

      <p
        className={`text-xs font-bold uppercase tracking-wider mb-3 ${risk.color}`}
      >
        {risk.label}
      </p>

      <div className="relative flex items-center justify-center w-full">
        <svg
          width="100%"
          viewBox={`0 0 ${radius * 2} ${radius + strokeWidth / 2}`}
          className="block"
        >
          {/* Background arc */}
          <path
            d={`M ${strokeWidth / 2},${radius} A ${innerRadius},${innerRadius} 0 0 1 ${radius * 2 - strokeWidth / 2},${radius}`}
            fill="none"
            stroke="#1e293b"
            strokeWidth={strokeWidth}
            strokeLinecap="round"
          />

          {/* Active arc */}
          <path
            d={`M ${strokeWidth / 2},${radius} A ${innerRadius},${innerRadius} 0 0 1 ${radius * 2 - strokeWidth / 2},${radius}`}
            fill="none"
            stroke={activeColor}
            strokeWidth={strokeWidth}
            strokeDasharray={circumference}
            strokeDashoffset={strokeDashoffset}
            strokeLinecap="round"
            style={{
              transition:
                "stroke-dashoffset 1s cubic-bezier(0.65, 0, 0.35, 1), stroke 0.4s ease",
            }}
          />
        </svg>

        <div className="absolute bottom-0 text-center translate-y-1">
          <div className="flex items-baseline justify-center">
            <span className="text-4xl font-black text-white tracking-tighter">
              {animatedScore}
            </span>
            <span className="text-sm font-bold text-slate-500 ml-0.5">%</span>
          </div>
          <p className="text-[9px] text-slate-500 font-bold uppercase tracking-wider -mt-1">
            Trust Index
          </p>
        </div>
      </div>

      <div
        className={`mt-6 px-4 py-1.5 rounded-full bg-slate-800/80 border border-slate-700/50 text-[10px] font-bold uppercase tracking-widest shadow-inner ${risk.color}`}
      >
        {risk.label}
      </div>
    </div>
  );
};

export default Gauge;
