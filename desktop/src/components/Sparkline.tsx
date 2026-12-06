import { useId } from "react";

export interface SparklineProps {
  values: number[];
  max?: number;
  label: string;
  tone?: "default" | "accent" | "amber";
}

const WIDTH = 120;
const HEIGHT = 28;
const PAD_Y = 2;

export function Sparkline({
  values,
  max = 100,
  label,
  tone = "default",
}: SparklineProps) {
  const gradId = useId();
  const safeMax = max > 0 ? max : 100;

  if (values.length < 2) {
    return (
      <div className="sparkline-empty" role="img" aria-label={label}>
        Collecting samples…
      </div>
    );
  }

  const usableH = HEIGHT - PAD_Y * 2;
  const stepX = WIDTH / (values.length - 1);
  const points = values.map((raw, idx) => {
    const clamped = Number.isFinite(raw) ? Math.min(safeMax, Math.max(0, raw)) : 0;
    const x = idx * stepX;
    const y = PAD_Y + usableH - (clamped / safeMax) * usableH;
    return [Number(x.toFixed(2)), Number(y.toFixed(2))] as const;
  });

  const linePath = points
    .map(([x, y], idx) => `${idx === 0 ? "M" : "L"}${x},${y}`)
    .join(" ");
  const lastPoint = points[points.length - 1];
  const lastX = lastPoint ? lastPoint[0] : WIDTH;
  const areaPath = `${linePath} L${lastX},${HEIGHT} L0,${HEIGHT} Z`;

  return (
    <svg
      className={`sparkline sparkline-${tone}`}
      viewBox={`0 0 ${WIDTH} ${HEIGHT}`}
      preserveAspectRatio="none"
      role="img"
      aria-label={label}
    >
      <defs>
        <linearGradient id={gradId} x1="0" x2="0" y1="0" y2="1">
          <stop offset="0%" stopColor="currentColor" stopOpacity="0.22" />
          <stop offset="100%" stopColor="currentColor" stopOpacity="0.02" />
        </linearGradient>
      </defs>
      <path d={areaPath} fill={`url(#${gradId})`} />
      <path
        d={linePath}
        fill="none"
        stroke="currentColor"
        strokeWidth="1.5"
        strokeLinecap="round"
        strokeLinejoin="round"
        vectorEffect="non-scaling-stroke"
      />
    </svg>
  );
}
