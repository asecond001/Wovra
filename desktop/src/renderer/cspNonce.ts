/**
 * Captures the per-document CSP style nonce minted by `wovra://app/index.html` once at startup
 * and immediately removes the `<meta>` carrier from the DOM.
 *
 * Used strictly by trusted bundled components:
 * - CodeMirror 6 via `EditorView.cspNonce.of(nonce)`
 * - xterm.js `DomRenderer` via `withScopedStyleNonce` during synchronous mount/resize/theme calls
 */

let capturedNonce: string | undefined;
let initialized = false;

export function getStyleNonce(): string | undefined {
  if (!initialized && typeof document !== "undefined") {
    initialized = true;
    const meta = document.querySelector<HTMLMetaElement>('meta[name="wovra-style-nonce"]');
    const value = meta?.getAttribute("content")?.trim() || undefined;
    meta?.remove();
    capturedNonce = value;
  }
  return capturedNonce;
}

/**
 * Pure helper (also unit-testable with any Document-like target) that synchronously scopes
 * `target.createElement("style")` to attach `nonce` ONLY during `fn()`.
 *
 * Preserves the exact original unbound function / own property descriptor and invokes it via
 * `Reflect.apply`, avoiding `.bind()` wrapper accumulation across nested or repeated calls.
 */
export function withScopedStyleNonceOn<
  T,
  D extends {
    createElement(tagName: string, options?: ElementCreationOptions): { setAttribute(k: string, v: string): void };
  },
>(target: D, nonce: string | undefined, fn: () => T): T {
  if (!nonce) return fn();
  const ownDescriptor = Object.getOwnPropertyDescriptor(target, "createElement");
  const originalFn = target.createElement;

  const patched = function createElementWithNonce(
    this: D,
    tagName: string,
    _options?: ElementCreationOptions
  ) {
    const el = Reflect.apply(originalFn, this, arguments);
    if (typeof tagName === "string" && tagName.toLowerCase() === "style") {
      el.setAttribute("nonce", nonce);
    }
    return el;
  } as D["createElement"];

  Object.defineProperty(target, "createElement", {
    value: patched,
    writable: true,
    enumerable: ownDescriptor?.enumerable ?? false,
    configurable: true,
  });

  try {
    return fn();
  } finally {
    if (target.createElement === patched) {
      if (ownDescriptor) {
        Object.defineProperty(target, "createElement", ownDescriptor);
      } else {
        delete (target as unknown as Record<string, unknown>).createElement;
      }
    }
  }
}

/**
 * Synchronously scopes `document.createElement("style")` to attach the document's per-response
 * CSP nonce ONLY during the wrapped call (e.g. `term.open(host)` / `fit.fit()`).
 * Any `<style>` created outside this scope gets no nonce and remains blocked by strict CSP.
 */
export function withScopedStyleNonce<T>(fn: () => T): T {
  if (typeof document === "undefined") return fn();
  return withScopedStyleNonceOn(document, getStyleNonce(), fn);
}
