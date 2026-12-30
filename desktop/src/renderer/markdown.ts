/**
 * Zero-XSS Markdown AST parser & lightweight syntax tokenizer.
 *
 * Security invariants (ADR-002):
 * - Raw HTML tags are NEVER interpreted; they remain escaped plain text nodes.
 * - Links pass strict protocol validation (`https:`, `http:`, `mailto:` only);
 *   `javascript:`, `data:`, `vbscript:`, `file:` and control-character bypasses
 *   are rejected and rendered as plain text.
 * - Zero `dangerouslySetInnerHTML` usage anywhere in the renderer.
 */

export type InlineNode =
  | { type: "text"; text: string }
  | { type: "code"; text: string }
  | { type: "strong"; children: InlineNode[] }
  | { type: "em"; children: InlineNode[] }
  | { type: "del"; children: InlineNode[] }
  | { type: "link"; label: string; href: string };

export type BlockNode =
  | { type: "heading"; level: 1 | 2 | 3 | 4 | 5 | 6; children: InlineNode[] }
  | { type: "paragraph"; children: InlineNode[] }
  | { type: "code"; lang: string; code: string }
  | { type: "blockquote"; blocks: BlockNode[] }
  | { type: "list"; ordered: boolean; items: InlineNode[][] }
  | { type: "table"; headers: InlineNode[][]; rows: InlineNode[][][] }
  | { type: "hr" };

export type CodeTokenKind =
  | "plain"
  | "kw"
  | "str"
  | "num"
  | "comment"
  | "fn"
  | "type"
  | "op"
  | "diff-add"
  | "diff-del";

export interface CodeToken {
  kind: CodeTokenKind;
  text: string;
}

const ALLOWED_PROTOCOLS = new Set(["https:", "http:", "mailto:"]);

/**
 * Returns a normalized safe URL if its protocol is strictly allowed, or `null`.
 * Rejects control characters, whitespace-obfuscated schemes (`java\tscript:`),
 * `javascript:`, `data:`, `vbscript:`, `file:`, and protocol-relative `//` URLs.
 */
export function sanitizeUrl(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  // Reject any ASCII control characters or embedded newlines/tabs used in scheme obfuscation.
  if (/[\u0000-\u001f\u007f]/.test(trimmed)) return null;
  if (trimmed.startsWith("//")) return null;
  try {
    const parsed = new URL(trimmed);
    if (!ALLOWED_PROTOCOLS.has(parsed.protocol)) return null;
    return parsed.href;
  } catch {
    return null;
  }
}

/** Parses inline Markdown constructs (code, bold, italic, strikethrough, safe links). */
export function parseInline(input: string, depth = 0): InlineNode[] {
  if (!input) return [];
  if (depth > 4) return [{ type: "text", text: input }];

  const out: InlineNode[] = [];
  let i = 0;
  let buf = "";

  const flush = () => {
    if (buf) {
      out.push({ type: "text", text: buf });
      buf = "";
    }
  };

  while (i < input.length) {
    const ch = input[i];

    // Escaped punctuation
    if (ch === "\\" && i + 1 < input.length && /[\\`*_{}[\]()#+\-.!~|]/.test(input[i + 1])) {
      buf += input[i + 1];
      i += 2;
      continue;
    }

    // Inline code: `...`
    if (ch === "`") {
      const end = input.indexOf("`", i + 1);
      if (end > i + 1) {
        flush();
        out.push({ type: "code", text: input.slice(i + 1, end) });
        i = end + 1;
        continue;
      }
    }

    // Link: [label](url)
    if (ch === "[") {
      const closeBracket = input.indexOf("]", i + 1);
      if (closeBracket > i + 1 && input[closeBracket + 1] === "(") {
        const closeParen = findClosingParen(input, closeBracket + 2);
        if (closeParen > closeBracket + 2) {
          const label = input.slice(i + 1, closeBracket);
          const rawHref = input.slice(closeBracket + 2, closeParen);
          const safeHref = sanitizeUrl(rawHref);
          flush();
          if (safeHref) {
            out.push({ type: "link", label, href: safeHref });
          } else {
            // Unsafe URL is downgraded to plain text, never rendered as an anchor.
            out.push({ type: "text", text: label });
          }
          i = closeParen + 1;
          continue;
        }
      }
    }

    // Bold: **...** or __...__
    if ((ch === "*" && input[i + 1] === "*") || (ch === "_" && input[i + 1] === "_")) {
      const delim = ch + ch;
      const end = input.indexOf(delim, i + 2);
      if (end > i + 2) {
        flush();
        out.push({ type: "strong", children: parseInline(input.slice(i + 2, end), depth + 1) });
        i = end + 2;
        continue;
      }
    }

    // Strikethrough: ~~...~~
    if (ch === "~" && input[i + 1] === "~") {
      const end = input.indexOf("~~", i + 2);
      if (end > i + 2) {
        flush();
        out.push({ type: "del", children: parseInline(input.slice(i + 2, end), depth + 1) });
        i = end + 2;
        continue;
      }
    }

    // Italic: *...* (avoid matching ** or space after *)
    if (ch === "*" && input[i + 1] !== "*" && input[i + 1] !== " ") {
      const end = input.indexOf("*", i + 1);
      if (end > i + 1 && input[end - 1] !== " ") {
        flush();
        out.push({ type: "em", children: parseInline(input.slice(i + 1, end), depth + 1) });
        i = end + 1;
        continue;
      }
    }

    buf += ch;
    i++;
  }

  flush();
  return out;
}

function findClosingParen(input: string, start: number): number {
  let depth = 1;
  for (let i = start; i < input.length; i++) {
    const ch = input[i];
    if (ch === "(") depth++;
    else if (ch === ")") {
      depth--;
      if (depth === 0) return i;
    } else if (ch === "\n") {
      return -1;
    }
  }
  return -1;
}

function isTableSeparator(line: string): boolean {
  const trimmed = line.trim();
  if (!trimmed.includes("-")) return false;
  const cells = splitTableRow(trimmed);
  return cells.length >= 2 && cells.every((c) => /^:?-{3,}:?$/.test(c.trim()));
}

function splitTableRow(line: string): string[] {
  const trimmed = line.trim().replace(/^\|/, "").replace(/\|$/, "");
  return trimmed.split("|").map((c) => c.trim());
}

/** Quotes in quotes, all blocks and items of a text, and its length. Beyond it is plain text. */
export const MAX_QUOTE_DEPTH = 12;
export const MAX_NODES = 5_000;
export const MAX_SOURCE = 200_000;

const plainBlock = (text: string): BlockNode => ({
  type: "paragraph",
  children: [{ type: "text", text }],
});

/**
 * Parses Markdown text into a safe block AST (handles partial/streaming fences gracefully).
 * What a text can ask for is limited, as it may come from anywhere: the rest stays as written.
 */
export function parseMarkdown(source: string): BlockNode[] {
  if (source.length > MAX_SOURCE) return [plainBlock(source)];
  return parseBlocks(source, 0, { left: MAX_NODES });
}

function parseBlocks(source: string, depth: number, budget: { left: number }): BlockNode[] {
  if (!source) return [];
  const lines = source.replace(/\r\n?/g, "\n").split("\n");
  const blocks: BlockNode[] = [];
  let i = 0;

  while (i < lines.length) {
    const line = lines[i];
    const trimmed = line.trim();

    if (!trimmed) {
      i++;
      continue;
    }

    budget.left -= 1;
    if (budget.left < 0) {
      blocks.push(plainBlock(lines.slice(i).join("\n")));
      break;
    }

    // Fenced code block (``` or ~~~)
    const fence = /^(`{3,}|~{3,})\s*([a-zA-Z0-9_+-]*)\s*$/.exec(trimmed);
    if (fence) {
      const marker = fence[1][0];
      const minLen = fence[1].length;
      const lang = fence[2] || "";
      const codeLines: string[] = [];
      i++;
      while (i < lines.length) {
        const closeLine = lines[i].trim();
        if (closeLine.startsWith(marker.repeat(minLen)) && new RegExp(`^${marker}{${minLen},}\\s*$`).test(closeLine)) {
          i++;
          break;
        }
        codeLines.push(lines[i]);
        i++;
      }
      blocks.push({ type: "code", lang, code: codeLines.join("\n") });
      continue;
    }

    // Heading (# .. ######)
    const heading = /^(#{1,6})\s+(.+?)\s*#*$/.exec(trimmed);
    if (heading) {
      blocks.push({
        type: "heading",
        level: heading[1].length as 1 | 2 | 3 | 4 | 5 | 6,
        children: parseInline(heading[2]),
      });
      i++;
      continue;
    }

    // Horizontal rule
    if (/^(?:-{3,}|\*{3,}|_{3,})$/.test(trimmed)) {
      blocks.push({ type: "hr" });
      i++;
      continue;
    }

    // Blockquote (> ...)
    if (/^>\s?/.test(trimmed)) {
      const quoteLines: string[] = [];
      while (i < lines.length && /^>\s?/.test(lines[i].trim())) {
        quoteLines.push(lines[i].trim().replace(/^>\s?/, ""));
        i++;
      }
      const quoted = quoteLines.join("\n");
      blocks.push({
        type: "blockquote",
        blocks:
          depth + 1 < MAX_QUOTE_DEPTH ? parseBlocks(quoted, depth + 1, budget) : [plainBlock(quoted)],
      });
      continue;
    }

    // GFM Table
    if (trimmed.includes("|") && i + 1 < lines.length && isTableSeparator(lines[i + 1])) {
      const headers = splitTableRow(trimmed).map((cell) => parseInline(cell));
      i += 2;
      const rows: InlineNode[][][] = [];
      while (i < lines.length && lines[i].trim().includes("|") && budget.left > 0) {
        budget.left -= headers.length;
        rows.push(splitTableRow(lines[i]).map((cell) => parseInline(cell)));
        i++;
      }
      blocks.push({ type: "table", headers, rows });
      continue;
    }

    // Unordered list
    if (/^[-*+]\s+/.test(trimmed)) {
      const items: InlineNode[][] = [];
      while (i < lines.length && budget.left >= 0 && /^[-*+]\s+/.test(lines[i].trim())) {
        budget.left -= 1;
        items.push(parseInline(lines[i].trim().replace(/^[-*+]\s+/, "")));
        i++;
      }
      blocks.push({ type: "list", ordered: false, items });
      continue;
    }

    // Ordered list
    if (/^\d+\.\s+/.test(trimmed)) {
      const items: InlineNode[][] = [];
      while (i < lines.length && budget.left >= 0 && /^\d+\.\s+/.test(lines[i].trim())) {
        budget.left -= 1;
        items.push(parseInline(lines[i].trim().replace(/^\d+\.\s+/, "")));
        i++;
      }
      blocks.push({ type: "list", ordered: true, items });
      continue;
    }

    // Paragraph: collect contiguous non-special lines
    const paraLines: string[] = [line];
    i++;
    while (i < lines.length) {
      const next = lines[i].trim();
      if (
        !next ||
        /^(`{3,}|~{3,})/.test(next) ||
        /^#{1,6}\s+/.test(next) ||
        /^>\s?/.test(next) ||
        /^[-*+]\s+/.test(next) ||
        /^\d+\.\s+/.test(next) ||
        /^(?:-{3,}|\*{3,}|_{3,})$/.test(next) ||
        (next.includes("|") && i + 1 < lines.length && isTableSeparator(lines[i + 1]))
      ) {
        break;
      }
      paraLines.push(lines[i]);
      i++;
    }
    blocks.push({ type: "paragraph", children: parseInline(paraLines.join("\n")) });
  }

  return blocks;
}

const KEYWORDS = new Set([
  "const", "let", "var", "function", "return", "if", "else", "for", "while", "switch",
  "case", "break", "continue", "import", "export", "from", "default", "type", "interface",
  "class", "extends", "implements", "new", "async", "await", "try", "catch", "finally",
  "throw", "true", "false", "null", "undefined", "void", "fn", "pub", "struct", "enum",
  "impl", "trait", "match", "mut", "use", "mod", "crate", "self", "Self", "where", "def",
  "None", "True", "False", "lambda", "with", "as", "pass", "yield", "in", "not", "and",
  "or", "SELECT", "FROM", "WHERE", "INSERT", "UPDATE", "DELETE", "CREATE", "TABLE",
]);

/** Pure-JS deterministic syntax tokenizer for fenced code blocks (zero HTML injection). */
export function tokenizeCode(code: string, lang = ""): CodeToken[] {
  const lowerLang = lang.toLowerCase();
  if (lowerLang === "diff" || lowerLang === "patch") {
    return code.split("\n").flatMap((line, idx, arr) => {
      const nl = idx < arr.length - 1 ? "\n" : "";
      const kind: CodeTokenKind = line.startsWith("+")
        ? "diff-add"
        : line.startsWith("-")
          ? "diff-del"
          : line.startsWith("@@")
            ? "kw"
            : "plain";
      return [{ kind, text: line + nl }];
    });
  }

  const tokens: CodeToken[] = [];
  const regex =
    /(\/\/[^\n]*|\/\*[\s\S]*?\*\/|#[^\n]*)|("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`)|\b(\d+(?:\.\d+)?(?:e[+-]?\d+)?|0x[0-9a-fA-F]+)\b|\b([A-Z][A-Za-z0-9_]*)\b|\b([a-zA-Z_$][a-zA-Z0-9_$]*)(?=\s*\()|\b([a-zA-Z_$][a-zA-Z0-9_$]*)\b/g;

  let lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = regex.exec(code)) !== null) {
    if (match.index > lastIndex) {
      tokens.push({ kind: "plain", text: code.slice(lastIndex, match.index) });
    }
    const [full, comment, str, num, typeName, fnName, ident] = match;
    if (comment) {
      tokens.push({ kind: "comment", text: full });
    } else if (str) {
      tokens.push({ kind: "str", text: full });
    } else if (num) {
      tokens.push({ kind: "num", text: full });
    } else if (typeName) {
      tokens.push({ kind: KEYWORDS.has(typeName) ? "kw" : "type", text: full });
    } else if (fnName) {
      tokens.push({ kind: KEYWORDS.has(fnName) ? "kw" : "fn", text: full });
    } else if (ident) {
      tokens.push({ kind: KEYWORDS.has(ident) ? "kw" : "plain", text: full });
    } else {
      tokens.push({ kind: "plain", text: full });
    }
    lastIndex = regex.lastIndex;
  }

  if (lastIndex < code.length) {
    tokens.push({ kind: "plain", text: code.slice(lastIndex) });
  }
  return tokens;
}
