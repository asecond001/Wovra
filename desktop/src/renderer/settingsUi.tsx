import { useEffect, useRef, type HTMLAttributes, type ReactNode } from "react";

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

/**
 * Asks before something that cannot be taken back, right where it was asked for. It comes into view
 * with the focus on the harmless answer, and hands the focus back to its row when it closes.
 */
export function Confirm({
  children,
  onCancel,
  action,
  ...rest
}: {
  /** What it is about and what follows. */
  children: ReactNode;
  onCancel: () => void;
  /** The button that does it. */
  action: ReactNode;
} & Data) {
  const box = useRef<HTMLDivElement | null>(null);
  const cancel = useRef<HTMLButtonElement | null>(null);
  useEffect(() => {
    const row = box.current?.closest(".set-item, .set-notice");
    cancel.current?.focus({ preventScroll: true });
    box.current?.scrollIntoView({ block: "nearest" });
    return () => {
      requestAnimationFrame(() => {
        if (document.activeElement !== document.body) return;
        const back =
          (row?.isConnected && row.querySelector<HTMLElement>("button:not(:disabled)")) ||
          document.querySelector<HTMLElement>('.settings-modal [role="tab"][aria-selected="true"]');
        back?.focus({ preventScroll: true });
      });
    };
  }, []);
  return (
    <div ref={box} className="set-confirm" role="alert" {...rest}>
      <span>{children}</span>
      <div className="set-actions">
        <button ref={cancel} type="button" className="set-btn" onClick={onCancel}>
          取消
        </button>
        {action}
      </div>
    </div>
  );
}
