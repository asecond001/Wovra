import { useMemo, useRef, type KeyboardEvent } from "react";

/**
 * Tells a real Enter from the one that confirms an IME candidate. Three signals are
 * combined because browsers disagree on the order of keydown and compositionend.
 */
export function useIme(onEnd?: () => void) {
  const composing = useRef(false);
  const ended = useRef(onEnd);
  ended.current = onEnd;
  return useMemo(
    () => ({
      composing,
      handlers: {
        onCompositionStart: () => {
          composing.current = true;
        },
        onCompositionEnd: () => {
          composing.current = false;
          ended.current?.();
        },
      },
      isSubmit: (e: KeyboardEvent) =>
        e.key === "Enter" &&
        !e.shiftKey &&
        !composing.current &&
        !e.nativeEvent.isComposing &&
        e.nativeEvent.keyCode !== 229,
    }),
    []
  );
}
