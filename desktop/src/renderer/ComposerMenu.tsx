import { useEffect, useLayoutEffect, useRef, useState, type ReactNode, type RefObject } from "react";

const GAP = 8;

export interface Placement {
  side: "above" | "below";
  room: number;
}

/** Where a list next to `anchor` stays inside the conversation, and how tall it may be there. */
export function placeBeside(anchor: HTMLElement, preferred: number): Placement {
  const around = anchor.closest(".session-col")?.getBoundingClientRect();
  const at = anchor.getBoundingClientRect();
  const above = at.top - (around?.top ?? 0) - GAP * 2;
  const below = (around?.bottom ?? window.innerHeight) - at.bottom - GAP * 2;
  const side = above >= Math.min(preferred, below) ? "above" : "below";
  return { side, room: Math.max(0, side === "above" ? above : below) };
}

/**
 * A menu that hangs on the button that opened it. It opens to the side with more room and never
 * grows past it. Arrow keys move through its items, Escape closes it and returns to the button.
 */
export function ComposerMenu({
  anchorRef,
  label,
  align,
  onClose,
  children,
  ...rest
}: {
  anchorRef: RefObject<HTMLButtonElement | null>;
  label: string;
  align: "start" | "end";
  onClose: () => void;
  children: ReactNode;
  [data: `data-${string}`]: string | undefined;
}) {
  const ref = useRef<HTMLDivElement | null>(null);
  const [place, setPlace] = useState<Placement>({ side: "above", room: 320 });
  const close = useRef(onClose);
  close.current = onClose;

  useLayoutEffect(() => {
    const fit = () => {
      const anchor = anchorRef.current;
      if (!anchor) return;
      const { side, room } = placeBeside(anchor, 320);
      setPlace({ side, room: Math.max(96, Math.min(360, room)) });
    };
    fit();
    window.addEventListener("resize", fit);
    return () => window.removeEventListener("resize", fit);
  }, [anchorRef]);

  useEffect(() => {
    const menu = ref.current;
    const first =
      menu?.querySelector<HTMLElement>('[role="menuitemradio"][aria-checked="true"]') ??
      menu?.querySelector<HTMLElement>("button:not(:disabled)");
    first?.focus({ preventScroll: true });
    first?.scrollIntoView({ block: "nearest" });
    const onDown = (e: MouseEvent) => {
      const at = e.target as Node;
      if (!ref.current?.contains(at) && !anchorRef.current?.contains(at)) close.current();
    };
    document.addEventListener("mousedown", onDown);
    return () => document.removeEventListener("mousedown", onDown);
  }, [anchorRef]);

  return (
    <div
      ref={ref}
      role="menu"
      aria-label={label}
      className="cv-menu motion-popover"
      data-side={place.side}
      data-align={align}
      style={{ maxHeight: place.room }}
      onKeyDown={(e) => {
        if (e.key === "Escape") {
          e.preventDefault();
          e.stopPropagation();
          onClose();
          anchorRef.current?.focus();
          return;
        }
        if (e.key === "Tab") {
          onClose();
          return;
        }
        const items = [...(ref.current?.querySelectorAll<HTMLElement>("button:not(:disabled)") ?? [])];
        const at = items.indexOf(document.activeElement as HTMLElement);
        const to =
          e.key === "ArrowDown"
            ? (at + 1) % items.length
            : e.key === "ArrowUp"
              ? (at - 1 + items.length) % items.length
              : e.key === "Home"
                ? 0
                : e.key === "End"
                  ? items.length - 1
                  : -1;
        if (to < 0 || items.length === 0) return;
        e.preventDefault();
        items[to].focus();
      }}
      {...rest}
    >
      {children}
    </div>
  );
}
