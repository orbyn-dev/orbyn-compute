export type IconShape =
  | { t: "path"; d: string }
  | { t: "circle"; cx: string; cy: string; r: string }
  | { t: "rect"; x: string; y: string; width: string; height: string; rx?: string };

export const ICONS = {
  cpu: [
    { t: "rect", x: "6.5", y: "6.5", width: "11", height: "11", rx: "1.5" },
    {
      t: "path",
      d: "M9.5 3.5v3M14.5 3.5v3M9.5 17.5v3M14.5 17.5v3M3.5 9.5h3M3.5 14.5h3M17.5 9.5h3M17.5 14.5h3",
    },
  ],
  laptop: [
    { t: "rect", x: "5", y: "5", width: "14", height: "10", rx: "1.5" },
    { t: "path", d: "M3 18.5h18" },
  ],
  term: [
    { t: "rect", x: "3", y: "4.5", width: "18", height: "15", rx: "2.5" },
    { t: "path", d: "M7.5 10l3 2-3 2M12.5 15h4" },
  ],
  user: [
    { t: "circle", cx: "12", cy: "8.5", r: "3.5" },
    { t: "path", d: "M5 20c1-3.5 3.8-5.5 7-5.5s6 2 7 5.5" },
  ],
  shield: [
    {
      t: "path",
      d: "M12 3.5l7 2.8v5.4c0 4.3-3 7.5-7 8.8-4-1.3-7-4.5-7-8.8V6.3z",
    },
  ],
  lock: [
    { t: "rect", x: "5", y: "10.5", width: "14", height: "9.5", rx: "2" },
    { t: "path", d: "M8 10.5V8a4 4 0 0 1 8 0v2.5" },
  ],
  key: [
    { t: "circle", cx: "8", cy: "14", r: "4" },
    { t: "path", d: "M11 11l8.5-8.5M16 6l2.5 2.5" },
  ],
  refresh: [
    {
      t: "path",
      d: "M19.5 12a7.5 7.5 0 1 1-2.2-5.3M19.5 4.5v4h-4",
    },
  ],
  play: [{ t: "path", d: "M8 5.5v13l10.5-6.5z" }],
  pause: [{ t: "path", d: "M8.5 5.5v13M15.5 5.5v13" }],
  stop: [{ t: "rect", x: "6.5", y: "6.5", width: "11", height: "11", rx: "2" }],
  trash: [
    {
      t: "path",
      d: "M4.5 7h15M9.5 7V5h5v2M6.5 7l1 12.5h9l1-12.5",
    },
  ],
  copy: [
    { t: "rect", x: "8", y: "8", width: "11.5", height: "11.5", rx: "2" },
    { t: "path", d: "M5 15.5V6a1.5 1.5 0 0 1 1.5-1.5H16" },
  ],
  check2: [{ t: "path", d: "M5.5 12.5l4 4 9-9" }],
  ok: [
    { t: "circle", cx: "12", cy: "12", r: "8.5" },
    { t: "path", d: "M8.5 12.5l2.5 2.5 4.5-5" },
  ],
  alert: [
    { t: "path", d: "M12 4l9 15.5H3z" },
    { t: "path", d: "M12 10v4M12 17h.01" },
  ],
  info: [
    { t: "circle", cx: "12", cy: "12", r: "8.5" },
    { t: "path", d: "M12 11v5M12 8h.01" },
  ],
  cloudoff: [
    {
      t: "path",
      d: "M4 4l16 16M8 7.5A5.5 5.5 0 0 1 17.4 10 4 4 0 0 1 19.6 17M15 18H7.5a4 4 0 0 1-1.2-7.8",
    },
  ],
  search: [
    { t: "circle", cx: "11", cy: "11", r: "6.5" },
    { t: "path", d: "M16 16l4.5 4.5" },
  ],
  sliders: [
    { t: "path", d: "M4 7h9M17 7h3M4 17h3M11 17h9" },
    { t: "circle", cx: "15", cy: "7", r: "2" },
    { t: "circle", cx: "9", cy: "17", r: "2" },
  ],
  gear: [
    { t: "circle", cx: "12", cy: "12", r: "3" },
    {
      t: "path",
      d: "M12.22 2h-.44a2 2 0 0 0-2 2v.18a2 2 0 0 1-1 1.73l-.43.25a2 2 0 0 1-2 0l-.15-.08a2 2 0 0 0-2.73.73l-.22.38a2 2 0 0 0 .73 2.73l.15.1a2 2 0 0 1 1 1.72v.51a2 2 0 0 1-1 1.74l-.15.09a2 2 0 0 0-.73 2.73l.22.38a2 2 0 0 0 2.73.73l.15-.08a2 2 0 0 1 2 0l.43.25a2 2 0 0 1 1 1.73V20a2 2 0 0 0 2 2h.44a2 2 0 0 0 2-2v-.18a2 2 0 0 1 1-1.73l.43-.25a2 2 0 0 1 2 0l.15.08a2 2 0 0 0 2.73-.73l.22-.39a2 2 0 0 0-.73-2.73l-.15-.08a2 2 0 0 1-1-1.74v-.5a2 2 0 0 1 1-1.74l.15-.09a2 2 0 0 0 .73-2.73l-.22-.38a2 2 0 0 0-2.73-.73l-.15.08a2 2 0 0 1-2 0l-.43-.25a2 2 0 0 1-1-1.73V4a2 2 0 0 0-2-2z",
    },
  ],
  sun: [
    { t: "circle", cx: "12", cy: "12", r: "3.8" },
    {
      t: "path",
      d: "M12 3v2M12 19v2M3 12h2M19 12h2M5.6 5.6l1.4 1.4M17 17l1.4 1.4M5.6 18.4L7 17M17 7l1.4-1.4",
    },
  ],
  moon: [{ t: "path", d: "M19.5 14.5A8 8 0 0 1 9.5 4.5a8 8 0 1 0 10 10z" }],
  activity: [{ t: "path", d: "M3.5 12h4l2.5-6 4 12 2.5-6h4" }],
  plug: [
    {
      t: "path",
      d: "M9 3.5v5M15 3.5v5M6.5 8.5h11V12a5.5 5.5 0 0 1-11 0zM12 17.5v3",
    },
  ],
  files: [
    {
      t: "path",
      d: "M8 3.5h7l4 4v10a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2v-12a2 2 0 0 1 2-2z",
    },
    { t: "path", d: "M15 3.5v4h4M3.5 8v11a2 2 0 0 0 2 2H14" },
  ],
  x: [{ t: "path", d: "M7 7l10 10M17 7L7 17" }],
  right: [{ t: "path", d: "M9.5 6l6 6-6 6" }],
  down: [{ t: "path", d: "M7 10l5 5 5-5" }],
  sidebar: [
    { t: "rect", x: "3.5", y: "4.5", width: "17", height: "15", rx: "2.5" },
    { t: "path", d: "M9.5 4.5v15" },
  ],
  plus: [{ t: "path", d: "M12 5v14M5 12h14" }],
  download: [
    { t: "path", d: "M12 4.5v10.5M8 11.5l4 4 4-4M4.5 18.5h15" },
  ],
} satisfies Record<string, IconShape[]>;

export type IconName = keyof typeof ICONS;

function Shape({ shape }: { shape: IconShape }) {
  switch (shape.t) {
    case "path":
      return <path d={shape.d} />;
    case "circle":
      return <circle cx={shape.cx} cy={shape.cy} r={shape.r} />;
    case "rect":
      return (
        <rect
          x={shape.x}
          y={shape.y}
          width={shape.width}
          height={shape.height}
          rx={shape.rx}
        />
      );
  }
}

export function Icon({
  name,
  small = false,
  size,
}: {
  name: IconName;
  small?: boolean;
  size?: number;
}) {
  const shapes: IconShape[] = ICONS[name];
  return (
    <svg
      className={small ? "ic sm" : "ic"}
      viewBox="0 0 24 24"
      style={size ? { width: size, height: size } : undefined}
      aria-hidden="true"
    >
      {shapes.map((shape, index) => (
        <Shape key={index} shape={shape} />
      ))}
    </svg>
  );
}
