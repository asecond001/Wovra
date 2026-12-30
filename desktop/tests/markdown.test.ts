import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { test } from "node:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import {
  MAX_CODE_TOKENS,
  MAX_NODES,
  MAX_QUOTE_DEPTH,
  MAX_SOURCE,
  parseInline,
  parseMarkdown,
  sanitizeUrl,
  tokenizeCode,
} from "../src/renderer/markdown";
import { MarkdownView, PlainOnError } from "../src/renderer/MarkdownView";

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

test("very deep quotes and very many blocks end as plain text and lose nothing", () => {
  const deep = `${">".repeat(18_000)} the end`;
  const spaced = `${"> ".repeat(9_000)}the end`;
  for (const text of [deep, spaced]) {
    let depth = 0;
    let blocks = parseMarkdown(text);
    while (blocks[0].type === "blockquote") {
      depth += 1;
      blocks = blocks[0].blocks;
    }
    assert.equal(depth, MAX_QUOTE_DEPTH);
    assert.match(renderToStaticMarkup(createElement(MarkdownView, { text })), /the end/);
  }
  for (const line of ["- x", "1. x", "# x", "> x\n", "---", "| a | b |"]) {
    const many = `| h | i |\n| --- | --- |\n${`${line}\n`.repeat(MAX_NODES * 2)}\nlast words`;
    const count = (all: ReturnType<typeof parseMarkdown>): number =>
      all.reduce(
        (n, b) =>
          n + 1 + (b.type === "blockquote" ? count(b.blocks) : b.type === "list" ? b.items.length : b.type === "table" ? b.rows.length : 0),
        0
      );
    const blocks = parseMarkdown(many);
    assert.ok(count(blocks) <= MAX_NODES + 3, `${line}: ${count(blocks)}`);
    assert.match(JSON.stringify(blocks[blocks.length - 1]), /last words/);
  }
  const long = `**${"x".repeat(MAX_SOURCE)}**`;
  assert.deepEqual(parseMarkdown(long), [{ type: "paragraph", children: [{ type: "text", text: long }] }]);
  // An ordinary quote in a quote is what it always was.
  assert.equal(JSON.stringify(parseMarkdown("> a\n> > b")).match(/blockquote/g)!.length, 2);
});

test("a message that cannot be shown is shown as it is written, until there is another", () => {
  const props = { text: "**raw**", children: "fine" };
  const boundary = new PlainOnError(props);
  assert.equal(boundary.render(), "fine");
  boundary.state = { ...boundary.state, ...PlainOnError.getDerivedStateFromError() };
  assert.match(renderToStaticMarkup(createElement("div", null, boundary.render())), /\*\*raw\*\*/);
  assert.equal(PlainOnError.getDerivedStateFromProps(props, boundary.state), null);
  assert.deepEqual(PlainOnError.getDerivedStateFromProps({ text: "new" }, boundary.state), {
    text: "new",
    hasFailed: false,
  });
});

/** Everything in a tree: blocks, items, rows, cells, and all that is in them. */
const nodesIn = (v: unknown): number =>
  Array.isArray(v)
    ? v.reduce<number>((n, x) => n + (Array.isArray(x) ? 1 : 0) + nodesIn(x), 0)
    : v && typeof v === "object"
      ? 1 + Object.entries(v).reduce((n, [k, x]) => n + (k === "tokens" ? 0 : nodesIn(x)), 0)
      : 0;

test("cells and what is inside of a line count as well, and what is beyond the limit stays as text", () => {
  const wide = `| a | b |\n| --- | --- |\n${"|".repeat(19_000)}\nafter the table`;
  const texts: Record<string, string> = {
    "one row far wider than its head": wide,
    "many rows wider than their head": `| a | b |\n| --- | --- |\n${`${"x|".repeat(300)}\n`.repeat(60)}\nafter the table`,
    "a head with too many cells": `${"x|".repeat(9_000)}\n${"---|".repeat(9_000)}\nafter the table`,
    "bold words": `${"**x** ".repeat(9_000)}after the table`,
    "code and links": `${"`x` [y](https://wovra.dev) ".repeat(6_000)}after the table`,
    "styles in styles": `${"**a ~~b *c* d~~ e** ".repeat(6_000)}after the table`,
    "items of many parts": `${`- ${"*x* ".repeat(200)}\n`.repeat(200)}\nafter the table`,
  };
  for (const [what, text] of Object.entries(texts)) {
    const blocks = parseMarkdown(text);
    assert.ok(nodesIn(blocks) <= MAX_NODES + 20, `${what}: ${nodesIn(blocks)}`);
    assert.match(renderToStaticMarkup(createElement(MarkdownView, { text })), /after the table/, what);
  }
  assert.ok(JSON.stringify(parseMarkdown(wide)).includes("|".repeat(19_000)), "the row is there as written");
  // Rows wider than their head are what they were, if there is room.
  const small = parseMarkdown("| a | b |\n| --- | --- |\n| 1 | 2 | 3 |");
  assert.equal(small[0].type === "table" && small[0].rows[0].length, 3);
});

test("code with very many parts is colored up to a limit and complete", () => {
  for (const lang of ["ts", "diff"]) {
    const code = Array(11_000).fill("+ f(1)").join("\n");
    const blocks = parseMarkdown(`\`\`\`${lang}\n${code}\n\`\`\`\n`.repeat(2));
    const all = blocks.flatMap((b) => (b.type === "code" ? [b] : []));
    assert.equal(all.length, 2);
    for (const b of all) assert.equal(b.tokens.map((t) => t.text).join(""), code);
    assert.ok(all.reduce((n, b) => n + b.tokens.length, 0) <= MAX_CODE_TOKENS + 2);
  }
});
