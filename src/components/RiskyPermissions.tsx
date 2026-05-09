interface Props {
  items: [string, number][];
}

export default function RiskyPermissions({ items }: Props) {
  const getColor = (score: number) => {
    if (score >= 0.7) return "bg-red-500";
    if (score >= 0.4) return "bg-orange-400";
    if(score >= 0.2) return "bg-yellow-400";
    return "bg-green-400";
  };

  return (
    <div className="space-y-2">
      {items.map(([perm, score]) => (
        <div
          key={perm}
          className="flex justify-between bg-zinc-800 p-2 rounded-lg"
        >
          <span
            className={`px-2 py-1 rounded-full text-black font-bold ${getColor(score)}`}
          >
            {perm}
          </span>

          <span>{(score * 100).toFixed(2)}%</span>
        </div>
      ))}
    </div>
  );
}
