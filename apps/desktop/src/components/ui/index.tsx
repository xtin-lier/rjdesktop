import { useEffect, useRef, type ButtonHTMLAttributes, type InputHTMLAttributes, type ReactNode, type SelectHTMLAttributes, type TextareaHTMLAttributes } from "react";
import { cliDisplayName, cliShortCode } from "../../utils/formatters";
import { Icon, type IconName } from "./Icons";

export { Icon, type IconName } from "./Icons";

export type UiTone = "neutral" | "info" | "ok" | "warn" | "bad" | "accent";

/* ---------- Buttons ---------- */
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

export interface IconButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  icon: IconName;
  iconSize?: "sm" | "md";
  label: string;
}

export function IconButton({
  icon,
  iconSize = "md",
  label,
  className = "",
  type = "button",
  ...rest
}: IconButtonProps) {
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

/* ---------- Badges, Dots, Avatars ---------- */
export function Pill({
  tone = "neutral",
  pulse = false,
  dot = false,
  title,
  className = "",
  children,
}: {
  tone?: UiTone;
  pulse?: boolean;
  dot?: boolean;
  title?: string;
  className?: string;
  children: ReactNode;
}) {
  const toneCls = tone === "neutral" ? "" : tone;
  return (
    <span className={["pill", toneCls, className].filter(Boolean).join(" ")} title={title}>
      {dot && <span className={`dot ${pulse ? "pulse" : ""}`} />}
      {children}
    </span>
  );
}

export function Tag({
  children,
  title,
  className = "",
}: {
  children: ReactNode;
  title?: string;
  className?: string;
}) {
  return (
    <span className={["tag", className].filter(Boolean).join(" ")} title={title}>
      {children}
    </span>
  );
}

export function StatusDot({
  tone = "neutral",
  pulse = false,
  title,
}: {
  tone?: UiTone;
  pulse?: boolean;
  title?: string;
}) {
  const colorMap: Record<UiTone, string> = {
    neutral: "var(--text-3)",
    info: "var(--info)",
    ok: "var(--ok)",
    warn: "var(--warn)",
    bad: "var(--bad)",
    accent: "var(--accent)",
  };
  return (
    <span
      className={`dot ${pulse ? "pulse" : ""}`}
      style={{ color: colorMap[tone] }}
      title={title}
      aria-label={title}
    />
  );
}

export function Spinner({ className = "" }: { className?: string }) {
  return <span className={["spinner", className].filter(Boolean).join(" ")} aria-hidden="true" />;
}

/* ---------- Notices ---------- */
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
    <div className={["notice", toneCls, className].filter(Boolean).join(" ")} role={tone === "bad" ? "alert" : undefined}>
      <Icon name={resolvedIcon} />
      <div className="grow">{children}</div>
    </div>
  );
}

/* ---------- Form Controls ---------- */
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

export function Textarea({ className = "", ...rest }: TextareaHTMLAttributes<HTMLTextAreaElement>) {
  return <textarea className={["textarea", className].filter(Boolean).join(" ")} {...rest} />;
}

/* ---------- Segmented Control & Tabs ---------- */
export interface SegmentOption<T extends string> {
  value: T;
  label: string;
  icon?: IconName;
}

export function SegmentedControl<T extends string>({
  options,
  value,
  onChange,
  variant = "seg",
  className = "",
}: {
  options: SegmentOption<T>[];
  value: T;
  onChange: (value: T) => void;
  variant?: "seg" | "mode-filter";
  className?: string;
}) {
  const cls =
    variant === "mode-filter"
      ? ["mode-filter", "mode-filter-7", className].filter(Boolean).join(" ")
      : ["seg", className].filter(Boolean).join(" ");
  return (
    <div className={cls} role="tablist">
      {options.map((opt) => (
        <button
          key={opt.value}
          type="button"
          role="tab"
          aria-selected={value === opt.value}
          className={value === opt.value ? "on" : ""}
          onClick={() => onChange(opt.value)}
        >
          {opt.icon && <Icon name={opt.icon} size="sm" />}
          {opt.label}
        </button>
      ))}
    </div>
  );
}

export interface TabOption<T extends string> {
  id: T;
  label: string;
  badge?: string | number;
}

export function Tabs<T extends string>({
  tabs,
  active,
  onChange,
  className = "",
}: {
  tabs: TabOption<T>[];
  active: T;
  onChange: (id: T) => void;
  className?: string;
}) {
  return (
    <div className={["tabs", className].filter(Boolean).join(" ")} role="tablist">
      {tabs.map((t) => (
        <button
          key={t.id}
          type="button"
          role="tab"
          aria-selected={active === t.id}
          className={active === t.id ? "on" : ""}
          onClick={() => onChange(t.id)}
        >
          <span>{t.label}</span>
          {t.badge !== undefined && <span className="n">{t.badge}</span>}
        </button>
      ))}
    </div>
  );
}

/* ---------- Cards, Sections, Stepper, EmptyState ---------- */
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

export function Stepper({ steps, currentIndex }: { steps: string[]; currentIndex: number }) {
  return (
    <div className="steps" aria-label="初始化步骤">
      {steps.map((label, idx) => {
        const stateCls = idx < currentIndex ? "done" : idx === currentIndex ? "cur" : "";
        return (
          <div key={label} className="row" style={{ gap: 6 }}>
            {idx > 0 && <span className="step-line" />}
            <span className={`step ${stateCls}`}>
              <span className="n">{idx < currentIndex ? "✓" : idx + 1}</span>
              <span>{label}</span>
            </span>
          </div>
        );
      })}
    </div>
  );
}

export function EmptyState({
  icon,
  title,
  description,
  action,
}: {
  icon?: IconName;
  title: string;
  description?: string;
  action?: ReactNode;
}) {
  return (
    <div className="empty-state">
      {icon && (
        <div className="empty-state-icon">
          <Icon name={icon} />
        </div>
      )}
      <h2>{title}</h2>
      {description && <p className="muted">{description}</p>}
      {action && <div className="empty-state-actions">{action}</div>}
    </div>
  );
}

/* ---------- Modal & Popover Menu ---------- */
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
  size?: "sm" | "md" | "lg";
  footer?: ReactNode;
  children: ReactNode;
}) {
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  if (!open) return null;
  const widthStyle = size === "lg" ? { width: 780 } : undefined;
  return (
    <div className="scrim" onClick={onClose} role="dialog" aria-modal="true">
      <div
        className={`modal ${size === "sm" ? "sm" : ""}`}
        style={widthStyle}
        onClick={(e) => e.stopPropagation()}
      >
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

export function PopoverContainer({
  open,
  onClose,
  className = "",
  children,
}: {
  open: boolean;
  onClose: () => void;
  className?: string;
  children: ReactNode;
}) {
  const ref = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) {
        onClose();
      }
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    document.addEventListener("mousedown", onDown);
    window.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onDown);
      window.removeEventListener("keydown", onKey);
    };
  }, [open, onClose]);

  if (!open) return null;
  return (
    <div ref={ref} className={className}>
      {children}
    </div>
  );
}

/* ---------- Agent Avatar, Crew Chip, Drawer ---------- */
export function AgentAvatar({
  cli,
  size = "md",
  off = false,
  title,
  className = "",
}: {
  cli?: string | null;
  size?: "sm" | "md" | "lg";
  off?: boolean;
  title?: string;
  className?: string;
}) {
  const normalized = cli && ["hermes", "opencode", "codex", "claude", "agy"].includes(cli) ? cli : "user";
  const cls = ["ag", off ? "off" : normalized, size === "lg" ? "lg" : size === "sm" ? "sm" : "", className]
    .filter(Boolean)
    .join(" ");
  return (
    <span className={cls} title={title ?? cliDisplayName(cli)}>
      {cliShortCode(cli)}
    </span>
  );
}

export function CrewChip({
  roleName,
  cli,
  modelId,
  available = true,
  unavailableReason,
  extra,
}: {
  roleName: string;
  cli: string;
  modelId: string;
  available?: boolean;
  unavailableReason?: string | null;
  extra?: ReactNode;
}) {
  return (
    <span
      className={`crew-chip ${available ? "" : "off"}`}
      title={unavailableReason ?? `${roleName} · ${cliDisplayName(cli)} · 模型由管理员配置`}
    >
      <AgentAvatar cli={cli} off={!available} />
      <b>{roleName}</b>
      <span className="role">{cliDisplayName(cli)}</span>
      <span className="model">{modelId}</span>
      {!available && <Pill tone="bad">已停用</Pill>}
      {extra}
    </span>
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
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  if (!open) return null;
  return (
    <>
      <div className="scrim drawer-scrim" onClick={onClose} />
      <aside className="drawer" role="dialog" aria-modal="true" onClick={(e) => e.stopPropagation()}>
        <div className="modal-h">
          <h2>{title}</h2>
          <IconButton icon="x" label="关闭" onClick={onClose} />
        </div>
        <div className="modal-b" style={{ flex: 1 }}>
          {children}
        </div>
        {footer && <div className="modal-f">{footer}</div>}
      </aside>
    </>
  );
}
