import {
  useEffect,
  type ButtonHTMLAttributes,
  type InputHTMLAttributes,
  type ReactNode,
  type SelectHTMLAttributes,
  type SVGProps,
} from "react";
import { cliDisplayName, cliShortCode } from "../utils/formatters";

export type IconName =
  | "grid"
  | "sliders"
  | "shield"
  | "users"
  | "archive"
  | "file"
  | "refresh"
  | "logout"
  | "check"
  | "x"
  | "alert"
  | "info"
  | "lock"
  | "plus"
  | "sun"
  | "moon"
  | "monitor"
  | "search"
  | "badge"
  | "key"
  | "user"
  | "git"
  | "chart"
  | "mail"
  | "download"
  | "chev";

const ICON_PATHS: Record<IconName, string> = {
  grid: "M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM13 13h7v7h-7z",
  sliders:
    "M4 6h10M18 6h2M4 12h4M12 12h8M4 18h12M16 4a2 2 0 1 0 0 4 2 2 0 0 0 0-4zM10 10a2 2 0 1 0 0 4 2 2 0 0 0 0-4zM18 16a2 2 0 1 0 0 4 2 2 0 0 0 0-4z",
  shield: "M12 3 4 6v6c0 5 3.5 8 8 9 4.5-1 8-4 8-9V6z",
  users:
    "M9 4.5a3.5 3.5 0 1 0 0 7 3.5 3.5 0 0 0 0-7zM2.5 20a6.5 6.5 0 0 1 13 0M16 4.5a3.5 3.5 0 0 1 0 7M18 14a6 6 0 0 1 3.5 6",
  archive: "M3 4h18v5H3zM5 9v11h14V9M10 13h4",
  file: "M14 3H6v18h12V7zM14 3v4h4",
  refresh: "M21 12a9 9 0 1 1-2.64-6.36M21 3v6h-6",
  logout: "M15 4h4v16h-4M10 8l-4 4 4 4M6 12h10",
  check: "m5 12 5 5L20 7",
  x: "M18 6 6 18M6 6l12 12",
  alert: "M12 3 2 20h20zM12 10v4M12 17v.5",
  info: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM12 11v5M12 8v.5",
  lock: "M7 11h10a2 2 0 0 1 2 2v6a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2v-6a2 2 0 0 1 2-2zM8 11V7a4 4 0 0 1 8 0v4",
  plus: "M12 5v14M5 12h14",
  sun: "M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8zM12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41",
  moon: "M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z",
  monitor: "M3 4h18v12H3zM8 20h8M12 16v4",
  search: "M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM20 20l-3.5-3.5",
  badge: "M12 4a4 4 0 1 0 0 8 4 4 0 0 0 0-8zM5 21a7 7 0 0 1 14 0",
  key: "M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4",
  user: "M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2M12 3a4 4 0 1 0 0 8 4 4 0 0 0 0-8z",
  git: "M6 3v12M18 9a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM6 21a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM18 9a9 9 0 0 1-9 9",
  chart: "M4 20V10M10 20V4M16 20v-7M22 20H2",
  mail: "M4 4h16a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2zM22 6l-10 7L2 6",
  download: "M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4M7 10l5 5 5-5M12 15V3",
  chev: "m9 18 6-6-6-6",
};

export type UiTone = "neutral" | "info" | "ok" | "warn" | "bad" | "accent";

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

export interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: "default" | "primary" | "danger" | "ghost";
  size?: "sm" | "md" | "lg";
  loading?: boolean;
}

export function Button({
  variant = "default",
  size = "md",
  loading = false,
  className = "",
  children,
  disabled,
  type = "button",
  ...rest
}: ButtonProps) {
  const cls = [
    "btn",
    variant !== "default" ? variant : "",
    size !== "md" ? size : "",
    className,
  ]
    .filter(Boolean)
    .join(" ");
  return (
    <button type={type} className={cls} disabled={disabled || loading} {...rest}>
      {loading && <Spinner />}
      {children}
    </button>
  );
}

export function IconButton({
  icon,
  iconSize = "md",
  label,
  className = "",
  type = "button",
  ...rest
}: ButtonHTMLAttributes<HTMLButtonElement> & {
  icon: IconName;
  iconSize?: "sm" | "md";
  label: string;
}) {
  return (
    <button
      type={type}
      className={["icon-btn", className].filter(Boolean).join(" ")}
      title={label}
      aria-label={label}
      {...rest}
    >
      <Icon name={icon} size={iconSize} />
    </button>
  );
}

export function Pill({
  tone = "neutral",
  title,
  className = "",
  children,
}: {
  tone?: UiTone;
  title?: string;
  className?: string;
  children: ReactNode;
}) {
  const toneCls = tone === "neutral" ? "" : tone;
  return (
    <span className={["pill", toneCls, className].filter(Boolean).join(" ")} title={title}>
      {children}
    </span>
  );
}

export function Tag({ children, title, className = "" }: { children: ReactNode; title?: string; className?: string }) {
  return (
    <span className={["tag", className].filter(Boolean).join(" ")} title={title}>
      {children}
    </span>
  );
}

export function Spinner({ className = "" }: { className?: string }) {
  return <span className={["spinner", className].filter(Boolean).join(" ")} aria-hidden="true" />;
}

export function Switch({
  checked,
  disabled,
  label,
  onToggle,
}: {
  checked: boolean;
  disabled?: boolean;
  label: string;
  onToggle: () => void;
}) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      title={label}
      className={`switch ${checked ? "on" : ""}`}
      disabled={disabled}
      onClick={onToggle}
    />
  );
}

export function Notice({
  tone = "neutral",
  icon,
  children,
  className = "",
}: {
  tone?: Exclude<UiTone, "accent">;
  icon?: IconName;
  children: ReactNode;
  className?: string;
}) {
  const defaultIcon: Record<Exclude<UiTone, "accent">, IconName> = {
    neutral: "info",
    info: "info",
    ok: "check",
    warn: "alert",
    bad: "alert",
  };
  const resolvedIcon = icon ?? defaultIcon[tone];
  const toneCls = tone === "neutral" ? "" : tone;
  return (
    <div
      className={["notice", toneCls, className].filter(Boolean).join(" ")}
      role={tone === "bad" ? "alert" : undefined}
    >
      <Icon name={resolvedIcon} />
      <div className="grow">{children}</div>
    </div>
  );
}

export function Field({
  label,
  hint,
  children,
}: {
  label: string;
  hint?: ReactNode;
  children: ReactNode;
}) {
  return (
    <label className="field">
      <span>{label}</span>
      {children}
      {hint && <span className="hint">{hint}</span>}
    </label>
  );
}

export function Input({ className = "", ...rest }: InputHTMLAttributes<HTMLInputElement>) {
  return <input className={["input", className].filter(Boolean).join(" ")} {...rest} />;
}

export function Select({ className = "", children, ...rest }: SelectHTMLAttributes<HTMLSelectElement>) {
  return (
    <select className={["select", className].filter(Boolean).join(" ")} {...rest}>
      {children}
    </select>
  );
}

export interface SegmentOption<T extends string> {
  value: T;
  label: string;
  badge?: number;
}

export function SegmentedControl<T extends string>({
  options,
  value,
  onChange,
  className = "",
}: {
  options: SegmentOption<T>[];
  value: T;
  onChange: (value: T) => void;
  className?: string;
}) {
  return (
    <div className={["seg", className].filter(Boolean).join(" ")} role="tablist">
      {options.map((opt) => (
        <button
          key={opt.value}
          type="button"
          role="tab"
          aria-selected={value === opt.value}
          className={value === opt.value ? "on" : ""}
          onClick={() => onChange(opt.value)}
        >
          <span>{opt.label}</span>
          {opt.badge !== undefined && <span className="seg-badge">{opt.badge}</span>}
        </button>
      ))}
    </div>
  );
}

export function Section({
  title,
  description,
  actions,
  children,
  className = "",
}: {
  title: ReactNode;
  description?: ReactNode;
  actions?: ReactNode;
  children?: ReactNode;
  className?: string;
}) {
  return (
    <section className={["section", className].filter(Boolean).join(" ")}>
      <div className="section-h">
        <div className="row">
          <h3 className="grow">{title}</h3>
          {actions}
        </div>
        {description && <p>{description}</p>}
      </div>
      {children !== undefined && <div className="section-b">{children}</div>}
    </section>
  );
}

export function KeyValueList({
  items,
  className = "",
}: {
  items: { label: string; value: ReactNode }[];
  className?: string;
}) {
  return (
    <dl className={["kv", className].filter(Boolean).join(" ")}>
      {items.map((item) => (
        <div key={item.label} className="kv-row">
          <dt>{item.label}</dt>
          <dd>{item.value}</dd>
        </div>
      ))}
    </dl>
  );
}

export function AgentAvatar({ cli }: { cli: string }) {
  const cls = ["hermes", "opencode", "claude", "codex", "agy"].includes(cli) ? cli : "codex";
  return (
    <span className={`ag ${cls}`} title={cliDisplayName(cli)}>
      {cliShortCode(cli)}
    </span>
  );
}

export function Modal({
  open,
  onClose,
  title,
  size = "md",
  footer,
  children,
}: {
  open: boolean;
  onClose: () => void;
  title: ReactNode;
  size?: "sm" | "md";
  footer?: ReactNode;
  children: ReactNode;
}) {
  useEffect(() => {
    if (!open) return;
    const onKey = (ev: KeyboardEvent) => {
      if (ev.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  if (!open) return null;
  return (
    <div
      className="scrim"
      role="dialog"
      aria-modal="true"
      onClick={(ev) => {
        if (ev.target === ev.currentTarget) onClose();
      }}
    >
      <div className={`modal ${size === "sm" ? "sm" : ""}`}>
        <div className="modal-h">
          <h2>{title}</h2>
          <IconButton icon="x" label="关闭" onClick={onClose} />
        </div>
        <div className="modal-b">{children}</div>
        {footer && <div className="modal-f">{footer}</div>}
      </div>
    </div>
  );
}

export function Drawer({
  open,
  onClose,
  title,
  footer,
  children,
}: {
  open: boolean;
  onClose: () => void;
  title: ReactNode;
  footer?: ReactNode;
  children: ReactNode;
}) {
  useEffect(() => {
    if (!open) return;
    const onKey = (ev: KeyboardEvent) => {
      if (ev.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  if (!open) return null;
  return (
    <div
      className="scrim drawer-scrim"
      role="dialog"
      aria-modal="true"
      onClick={(ev) => {
        if (ev.target === ev.currentTarget) onClose();
      }}
    >
      <aside className="drawer">
        <div className="modal-h">
          <h2>{title}</h2>
          <IconButton icon="x" label="关闭" onClick={onClose} />
        </div>
        <div className="modal-b grow">{children}</div>
        {footer && <div className="modal-f">{footer}</div>}
      </aside>
    </div>
  );
}
