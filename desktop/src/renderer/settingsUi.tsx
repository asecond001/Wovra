import type { HTMLAttributes, ReactNode } from "react";

/** The few shapes every settings page is made of. Their styles are in settings.css. */

type Data = { [key: `data-${string}`]: string | number | boolean | undefined };

export function Section({
  title,
  action,
  children,
}: {
  title?: string;
  action?: ReactNode;
  children: ReactNode;
}) {
  return (
    <section className="set-section">
      {(title || action) && (
        <header className="set-section-head">
          {title && <h3>{title}</h3>}
          {action}
        </header>
      )}
      <div className="set-group">{children}</div>
    </section>
  );
}

/** One label, at most one line below it, and one control. */
export function Row({
  label,
  note,
  tone,
  below,
  children,
  ...rest
}: {
  label: ReactNode;
  note?: ReactNode;
  tone?: "warn";
  /** Shown under the row while it needs more room, for example to confirm something. */
  below?: ReactNode;
  children?: ReactNode;
} & Data &
  Pick<HTMLAttributes<HTMLDivElement>, "role">) {
  return (
    <div className="set-item" {...rest}>
      <div className="set-row">
        <div className="set-row-text">
          <div className="set-label">{label}</div>
          {note && (
            <div className="set-note" data-tone={tone}>
              {note}
            </div>
          )}
        </div>
        {children && <div className="set-row-control">{children}</div>}
      </div>
      {below}
    </div>
  );
}

export function Switch({
  checked,
  label,
  disabled,
  onChange,
  ...rest
}: {
  checked: boolean;
  label: string;
  disabled?: boolean;
  onChange: (next: boolean) => void;
} & Data) {
  return (
    <button
      type="button"
      role="switch"
      className="set-switch"
      aria-checked={checked}
      aria-label={label}
      disabled={disabled}
      onClick={() => onChange(!checked)}
      {...rest}
    >
      <span aria-hidden="true" />
    </button>
  );
}

/** Something that needs the user. The original error is one click away. */
export function Notice({
  tone = "warn",
  detail,
  actions,
  children,
  ...rest
}: {
  tone?: "warn" | "error";
  detail?: string | null;
  actions?: ReactNode;
  children: ReactNode;
} & Data) {
  return (
    <div className="set-notice" data-tone={tone} role="alert" {...rest}>
      <div className="set-row">
        <div className="set-row-text">{children}</div>
        {actions && <div className="set-row-control">{actions}</div>}
      </div>
      {detail && (
        <details>
          <summary>详情</summary>
          <pre>{detail}</pre>
        </details>
      )}
    </div>
  );
}
