import { useMemo, useRef, type KeyboardEvent } from "react";

/** Pure check combining native `isComposing`, composition ref, and legacy `keyCode === 229`. */
export function isImeComposing(
  e: Pick<KeyboardEvent, "nativeEvent">,
  composingRef: boolean
): boolean {
  return composingRef || e.nativeEvent.isComposing || e.nativeEvent.keyCode === 229;
}

/**
 * Tells a real keystroke from one that confirms/navigates an IME candidate. Three signals are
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
      isComposing: (e: KeyboardEvent) => isImeComposing(e, composing.current),
      isSubmit: (e: KeyboardEvent) =>
        e.key === "Enter" && !e.shiftKey && !isImeComposing(e, composing.current),
    }),
    []
  );
}
