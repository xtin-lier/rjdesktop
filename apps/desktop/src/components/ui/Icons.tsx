import type { SVGProps } from "react";

export type IconName =
  | "plus"
  | "search"
  | "tasks"
  | "book"
  | "store"
  | "gear"
  | "check"
  | "x"
  | "chev"
  | "down"
  | "back"
  | "lock"
  | "alert"
  | "info"
  | "file"
  | "globe"
  | "tool"
  | "git"
  | "pause"
  | "stop"
  | "clip"
  | "send"
  | "panel"
  | "download"
  | "share"
  | "shield"
  | "logout"
  | "users"
  | "cpu"
  | "archive"
  | "sliders"
  | "badge"
  | "copy"
  | "pencil"
  | "grid"
  | "sun"
  | "moon"
  | "monitor"
  | "refresh"
  | "hand"
  | "expand"
  | "shrink"
  | "reload"
  | "fwd";

const ICON_PATHS: Record<IconName, string> = {
  plus: "M12 5v14M5 12h14",
  search: "M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM20 20l-3.5-3.5",
  tasks: "M4 6h16M4 12h16M4 18h10",
  book: "M4 5a2 2 0 0 1 2-2h13v16H6a2 2 0 0 0-2 2zM4 19V5",
  store: "M4 9 5.5 4h13L20 9M4 9v10h16V9M4 9h16M9 13h6",
  gear: "M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6zM12 2v3M12 19v3M4.2 4.2l2.1 2.1M17.7 17.7l2.1 2.1M2 12h3M19 12h3M4.2 19.8l2.1-2.1M17.7 6.3l2.1-2.1",
  check: "m5 12 5 5L20 7",
  x: "M18 6 6 18M6 6l12 12",
  chev: "m9 6 6 6-6 6",
  down: "m6 9 6 6 6-6",
  back: "m15 6-6 6 6 6",
  lock: "M7 11h10a2 2 0 0 1 2 2v6a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2v-6a2 2 0 0 1 2-2zM8 11V7a4 4 0 0 1 8 0v4",
  alert: "M12 3 2 20h20zM12 10v4M12 17v.5",
  info: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM12 11v5M12 8v.5",
  file: "M14 3H6v18h12V7zM14 3v4h4",
  globe: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18",
  tool: "M14.7 6.3a4 4 0 0 0-5.4 5.4L3 18l3 3 6.3-6.3a4 4 0 0 0 5.4-5.4l-2.5 2.5-2.4-.6-.6-2.4z",
  git: "M6 3.5a2.5 2.5 0 1 0 0 5 2.5 2.5 0 0 0 0-5zM6 15.5a2.5 2.5 0 1 0 0 5 2.5 2.5 0 0 0 0-5zM18 6.5a2.5 2.5 0 1 0 0 5 2.5 2.5 0 0 0 0-5zM6 8.5v7M18 11.5c0 4-6 3-11 5",
  pause: "M8 5v14M16 5v14",
  stop: "M6 6h12v12H6z",
  clip: "m21 11-8.5 8.5a5 5 0 0 1-7-7L14 4a3.5 3.5 0 0 1 5 5l-8.5 8.5a2 2 0 0 1-3-3L15 7",
  send: "M5 12h14M13 6l6 6-6 6",
  panel: "M3 4h18v16H3zM15 4v16",
  download: "M12 4v11M7 10l5 5 5-5M5 20h14",
  share: "M12 15V4M7 9l5-5 5 5M5 14v6h14v-6",
  shield: "M12 3 4 6v6c0 5 3.5 8 8 9 4.5-1 8-4 8-9V6z",
  logout: "M15 4h4v16h-4M10 8l-4 4 4 4M6 12h10",
  users: "M9 4.5a3.5 3.5 0 1 0 0 7 3.5 3.5 0 0 0 0-7zM2.5 20a6.5 6.5 0 0 1 13 0M16 4.5a3.5 3.5 0 0 1 0 7M18 14a6 6 0 0 1 3.5 6",
  cpu: "M6 6h12v12H6zM9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4",
  archive: "M3 4h18v5H3zM5 9v11h14V9M10 13h4",
  sliders: "M4 6h10M18 6h2M4 12h4M12 12h8M4 18h12M16 4a2 2 0 1 0 0 4 2 2 0 0 0 0-4zM10 10a2 2 0 1 0 0 4 2 2 0 0 0 0-4zM18 16a2 2 0 1 0 0 4 2 2 0 0 0 0-4z",
  badge: "M12 4a4 4 0 1 0 0 8 4 4 0 0 0 0-8zM5 21a7 7 0 0 1 14 0",
  copy: "M8 8h12v12H8zM16 8V5a1 1 0 0 0-1-1H5a1 1 0 0 0-1 1v10a1 1 0 0 0 1 1h3",
  pencil: "M4 20h4L19 9l-4-4L4 16zM13.5 6.5l4 4",
  grid: "M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM13 13h7v7h-7z",
  sun: "M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8zM12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41",
  moon: "M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z",
  monitor: "M3 4h18v12H3zM8 20h8M12 16v4",
  refresh: "M21 12a9 9 0 1 1-2.64-6.36M21 3v6h-6",
  hand: "M8 13V5.5a1.5 1.5 0 0 1 3 0V12M11 11V4.5a1.5 1.5 0 0 1 3 0V12M14 11.5V6a1.5 1.5 0 0 1 3 0v7c0 4-2.5 7-6.5 7-2.4 0-3.9-1-5.2-2.8L3.6 14a1.5 1.5 0 0 1 2.4-1.8L8 15",
  expand: "M14 4h6v6M10 20H4v-6M20 4l-7 7M4 20l7-7",
  shrink: "M4 14h6v6M20 10h-6V4M10 14l-7 7M14 10l7-7",
  reload: "M20 11a8 8 0 1 0-2.3 5.7M20 4v7h-7",
  fwd: "m9 6 6 6-6 6",
};

export interface IconProps extends SVGProps<SVGSVGElement> {
  name: IconName;
  size?: "sm" | "md";
}

export function Icon({ name, size = "md", className = "", ...rest }: IconProps) {
  const cls = ["i", size === "sm" ? "sm" : "", className].filter(Boolean).join(" ");
  return (
    <svg className={cls} viewBox="0 0 24 24" aria-hidden="true" {...rest}>
      <path d={ICON_PATHS[name]} />
    </svg>
  );
}
