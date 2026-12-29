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
 * Synchronously scopes `document.createElement("style")` to attach the document's per-response
 * CSP nonce ONLY during the wrapped call (e.g. `term.open(host)` / `fit.fit()`).
 * Any `<style>` created outside this scope gets no nonce and remains blocked by strict CSP.
 */
export function withScopedStyleNonce<T>(fn: () => T): T {
  const nonce = getStyleNonce();
  if (!nonce || typeof document === "undefined") return fn();
  const orig = document.createElement.bind(document);
  const patched = function createElementWithNonce(
    tagName: string,
    options?: ElementCreationOptions
  ): HTMLElement {
    const el = orig(tagName, options);
    if (tagName.toLowerCase() === "style") {
      el.setAttribute("nonce", nonce);
    }
    return el;
  } as typeof document.createElement;

  document.createElement = patched;
  try {
    return fn();
  } finally {
    if (document.createElement === patched) {
      document.createElement = orig;
    }
  }
}
