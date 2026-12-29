import assert from "node:assert/strict";
import { test } from "node:test";
import { withScopedStyleNonceOn } from "../src/renderer/cspNonce";

class FakeDoc {
  created: { tag: string; attrs: Record<string, string> }[] = [];

  createElement(tagName: string) {
    const rec = { tag: tagName, attrs: {} as Record<string, string> };
    this.created.push(rec);
    return {
      setAttribute(k: string, v: string) {
        rec.attrs[k] = v;
      },
    };
  }
}

test("withScopedStyleNonceOn preserves original prototype function across nesting, errors, and 25+ calls (P2 #7)", () => {
  const doc = new FakeDoc();
  const originalFn = doc.createElement;
  assert.equal(Object.prototype.hasOwnProperty.call(doc, "createElement"), false);

  // Nested calls attach nonce only inside the scope and restore cleanly
  withScopedStyleNonceOn(doc, "nonce-abc", () => {
    doc.createElement("style");
    withScopedStyleNonceOn(doc, "nonce-abc", () => {
      doc.createElement("div");
      doc.createElement("style");
    });
    doc.createElement("style");
  });
  doc.createElement("style"); // outside scope -> NO nonce

  assert.equal(doc.createElement, originalFn);
  assert.equal(Object.prototype.hasOwnProperty.call(doc, "createElement"), false);
  assert.deepEqual(
    doc.created.map((c) => [c.tag, c.attrs.nonce ?? null]),
    [
      ["style", "nonce-abc"],
      ["div", null],
      ["style", "nonce-abc"],
      ["style", "nonce-abc"],
      ["style", null],
    ]
  );

  // Exception inside callback still restores exact prototype identity
  assert.throws(() => {
    withScopedStyleNonceOn(doc, "nonce-err", () => {
      doc.createElement("style");
      throw new Error("boom");
    });
  }, /boom/);
  assert.equal(doc.createElement, originalFn);
  assert.equal(Object.prototype.hasOwnProperty.call(doc, "createElement"), false);

  // 25 consecutive calls (simulating repeated xterm fit/resize) accumulate zero wrappers
  for (let i = 0; i < 25; i++) {
    withScopedStyleNonceOn(doc, "nonce-loop", () => {
      doc.createElement("style");
    });
  }
  assert.equal(doc.createElement, originalFn);
  assert.equal(Object.prototype.hasOwnProperty.call(doc, "createElement"), false);

  // Own property descriptor is also restored verbatim
  const ownFn = doc.createElement;
  Object.defineProperty(doc, "createElement", {
    value: ownFn,
    writable: true,
    enumerable: true,
    configurable: true,
  });
  withScopedStyleNonceOn(doc, "nonce-own", () => {
    doc.createElement("style");
  });
  assert.equal(doc.createElement, ownFn);
  assert.equal(Object.getOwnPropertyDescriptor(doc, "createElement")?.enumerable, true);
});
