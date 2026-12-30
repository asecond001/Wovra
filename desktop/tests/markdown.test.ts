import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { test } from "node:test";
import { parseInline, parseMarkdown, sanitizeUrl, tokenizeCode } from "../src/renderer/markdown";

declare const __DESKTOP__: string;

test("markdown parses headings, lists, blockquotes, tables, and fenced code blocks", () => {
  const md = [
    "# 标题一",
    "",
    "正文含 **加粗**、*斜体*、~~删除~~、`inline()` 和 [安全链接](https://example.com/docs?a=1)。",
    "",
    "> 引用段落",
    "",
    "- 列表项 A",
    "- 列表项 B",
    "",
    "| 列1 | 列2 |",
    "| --- | --- |",
    "| 值A | 值B |",
    "",
    "```ts",
    "const x = 42; // comment",
    "```",
  ].join("\n");

  const blocks = parseMarkdown(md);
  assert.deepEqual(
    blocks.map((b) => b.type),
    ["heading", "paragraph", "blockquote", "list", "table", "code"]
  );
  assert.equal(blocks[0].type === "heading" ? blocks[0].level : 0, 1);
  assert.equal(blocks[5].type === "code" ? blocks[5].lang : "", "ts");

  const tokens = tokenizeCode("const x = 42; // comment", "ts");
  assert.ok(tokens.some((t) => t.kind === "kw" && t.text === "const"));
  assert.ok(tokens.some((t) => t.kind === "num" && t.text === "42"));
  assert.ok(tokens.some((t) => t.kind === "comment" && t.text.includes("comment")));
});

test("markdown link sanitizer blocks XSS protocols and control-character bypasses", () => {
  assert.equal(sanitizeUrl("https://wovra.dev/guide"), "https://wovra.dev/guide");
  assert.equal(sanitizeUrl("http://localhost:3000"), "http://localhost:3000/");
  assert.equal(sanitizeUrl("mailto:dev@wovra.dev"), "mailto:dev@wovra.dev");

  const dangerous = [
    "javascript:alert(1)",
    "JAVASCRIPT:alert(1)",
    "java\tscript:alert(1)",
    "java\nscript:alert(1)",
    "vbscript:msgbox(1)",
    "data:text/html,<script>alert(1)</script>",
    "file:///etc/passwd",
    "//evil.example/payload.js",
    "",
  ];
  for (const url of dangerous) {
    assert.equal(sanitizeUrl(url), null, `must block ${JSON.stringify(url)}`);
  }

  // Dangerous markdown links downgrade to plain text nodes, never `link` nodes.
  const inlines = parseInline("[click me](javascript:alert(1)) and [ok](https://wovra.dev)");
  const links = inlines.filter((n) => n.type === "link");
  assert.equal(links.length, 1);
  assert.equal(links[0].type === "link" ? links[0].href : "", "https://wovra.dev/");
  assert.ok(inlines.some((n) => n.type === "text" && n.text.includes("click me")));
});

test("raw HTML/XSS payloads remain inert text nodes and renderer has zero dangerouslySetInnerHTML", () => {
  const payload = `<script>alert('xss')</script> <img src=x onerror=alert(1)> <svg onload=alert(2)>`;
  const blocks = parseMarkdown(payload);
  assert.equal(blocks.length, 1);
  assert.equal(blocks[0].type, "paragraph");
  if (blocks[0].type === "paragraph") {
    assert.equal(blocks[0].children.length, 1);
    assert.equal(blocks[0].children[0].type, "text");
    assert.equal(blocks[0].children[0].text, payload);
  }

  // Audit every renderer source file to enforce zero JSX/JS `dangerouslySetInnerHTML` usage.
  const rendererDir = path.join(__DESKTOP__, "src/renderer");
  const files = readdirSync(rendererDir).filter((f) => f.endsWith(".ts") || f.endsWith(".tsx"));
  for (const file of files) {
    const src = readFileSync(path.join(rendererDir, file), "utf8");
    const stripped = src.replace(/\/\*[\s\S]*?\*\/|\/\/[^\n]*/g, "");
    assert.equal(
      stripped.includes("dangerouslySetInnerHTML"),
      false,
      `${file} must never use dangerouslySetInnerHTML`
    );
  }
});
