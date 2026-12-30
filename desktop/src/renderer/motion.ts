import { useEffect, useLayoutEffect, useState, type CSSProperties, type RefObject } from "react";

/**
 * Unified Motion System tokens (Wovra v0.3.0 Phase 3).
 *
 * Only GPU-composited properties (`transform`, `opacity`, `clip-path`) are animated.
 * Bound strictly to `theme.reduce_motion` and OS `prefers-reduced-motion: reduce`.
 */
export const MOTION_TOKENS = {
  easeOutExpo: "cubic-bezier(0.22, 1, 0.36, 1)",
  easeSpringSubtle: "cubic-bezier(0.34, 1.35, 0.64, 1)",
  easeExit: "cubic-bezier(0.4, 0, 1, 1)",
  durMicroMs: 120,
  durUiMs: 200,
  durLayoutMs: 280,
  durExitMs: 150,
  durAmbientMs: 1800,
  enterSlidePx: 6,
  modalScaleFrom: 0.97,
} as const;

export interface MotionVars {
  "--ease-out-expo": string;
  "--ease-spring-subtle": string;
  "--ease-exit": string;
  "--dur-micro": string;
  "--dur-ui": string;
  "--dur-layout": string;
  "--dur-exit": string;
  "--dur-ambient": string;
  "--motion": string;
  "--motion-slide-px": string;
  "--motion-scale-from": string;
}

/** Resolves effective reduced-motion flag from theme setting + OS media preference. */
export function resolveReduceMotion(
  themeReduceMotion: boolean | undefined,
  osPrefersReduced: boolean
): boolean {
  return Boolean(themeReduceMotion) || osPrefersReduced;
}

/**
 * Produces CSS custom properties for the Unified Motion System.
 * When `reduceMotion` is true, displacements collapse to `0px`, scale to `1`,
 * and all transition durations collapse to `0ms`.
 */
export function motionVars(reduceMotion: boolean): MotionVars {
  if (reduceMotion) {
    return {
      "--ease-out-expo": MOTION_TOKENS.easeOutExpo,
      "--ease-spring-subtle": MOTION_TOKENS.easeSpringSubtle,
      "--ease-exit": MOTION_TOKENS.easeExit,
      "--dur-micro": "0ms",
      "--dur-ui": "0ms",
      "--dur-layout": "0ms",
      "--dur-exit": "0ms",
      "--dur-ambient": "0ms",
      "--motion": "0ms",
      "--motion-slide-px": "0px",
      "--motion-scale-from": "1",
    };
  }
  return {
    "--ease-out-expo": MOTION_TOKENS.easeOutExpo,
    "--ease-spring-subtle": MOTION_TOKENS.easeSpringSubtle,
    "--ease-exit": MOTION_TOKENS.easeExit,
    "--dur-micro": `${MOTION_TOKENS.durMicroMs}ms`,
    "--dur-ui": `${MOTION_TOKENS.durUiMs}ms`,
    "--dur-layout": `${MOTION_TOKENS.durLayoutMs}ms`,
    "--dur-exit": `${MOTION_TOKENS.durExitMs}ms`,
    "--dur-ambient": `${MOTION_TOKENS.durAmbientMs}ms`,
    "--motion": `${MOTION_TOKENS.durMicroMs}ms`,
    "--motion-slide-px": `${MOTION_TOKENS.enterSlidePx}px`,
    "--motion-scale-from": String(MOTION_TOKENS.modalScaleFrom),
  };
}

/** Subscribes to OS `prefers-reduced-motion: reduce` and combines with theme setting. */
export function useReducedMotion(themeReduceMotion?: boolean): boolean {
  const [osReduced, setOsReduced] = useState<boolean>(() => {
    if (typeof window === "undefined" || typeof window.matchMedia !== "function") return false;
    return window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  });

  useEffect(() => {
    if (typeof window === "undefined" || typeof window.matchMedia !== "function") return;
    const mq = window.matchMedia("(prefers-reduced-motion: reduce)");
    const update = () => setOsReduced(mq.matches);
    update();
    mq.addEventListener("change", update);
    return () => mq.removeEventListener("change", update);
  }, []);

  return resolveReduceMotion(themeReduceMotion, osReduced);
}

/**
 * Computes a GPU-only `transform` style (`translate3d` + `scaleX`) for a shared sliding
 * pill indicator inside a horizontal tablist or segmented control.
 * Never animates `width` or `left`.
 *
 * Uses `ResizeObserver` on both the container and its active button plus a rAF re-measure
 * so reopening a previously unmounted drawer/tablist always aligns accurately (P2 #10).
 */
export function useSlidingIndicator(
  containerRef: RefObject<HTMLElement | null>,
  activeKey: string
): CSSProperties {
  const [style, setStyle] = useState<CSSProperties>({ opacity: 0 });

  useLayoutEffect(() => {
    const container = containerRef.current;
    if (!container) {
      setStyle({ opacity: 0 });
      return;
    }

    const measure = () => {
      const active = container.querySelector<HTMLElement>(
        '[aria-selected="true"], [aria-pressed="true"], .active'
      );
      if (!active) {
        setStyle({ opacity: 0 });
        return;
      }
      const cRect = container.getBoundingClientRect();
      const aRect = active.getBoundingClientRect();
      if (cRect.width <= 0 || aRect.width <= 0) return;
      const x = aRect.left - cRect.left;
      const scaleX = aRect.width / cRect.width;
      setStyle({
        opacity: 1,
        transform: `translate3d(${x.toFixed(1)}px, 0, 0) scaleX(${scaleX.toFixed(4)})`,
      });
    };

    measure();
    const rafId = window.requestAnimationFrame(measure);
    const ro = new ResizeObserver(measure);
    ro.observe(container);
    const activeEl = container.querySelector<HTMLElement>(
      '[aria-selected="true"], [aria-pressed="true"], .active'
    );
    if (activeEl) ro.observe(activeEl);
    return () => {
      window.cancelAnimationFrame(rafId);
      ro.disconnect();
    };
  }, [containerRef, activeKey]);

  return style;
}
