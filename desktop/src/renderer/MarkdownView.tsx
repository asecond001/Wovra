import { Fragment, useMemo, useState } from "react";
import { parseMarkdown, tokenizeCode, type BlockNode, type InlineNode } from "./markdown";

/**
 * Pure React Markdown renderer with zero `dangerouslySetInnerHTML`.
 * Supports headings, paragraphs, lists, blockquotes, GFM tables, inline code,
 * syntax-highlighted fenced code blocks with one-click copy, and protocol-validated links.
 */
export function MarkdownView({
  text,
  className = "",
}: {
  text: string;
  className?: string;
}) {
  const blocks = useMemo(() => parseMarkdown(text), [text]);
  if (blocks.length === 0) return null;
  return (
    <div className={`md-root ${className}`.trim()} data-markdown="true">
      {blocks.map((block, idx) => (
        <Block key={idx} node={block} />
      ))}
    </div>
  );
}

function Block({ node }: { node: BlockNode }) {
  switch (node.type) {
    case "heading": {
      const Tag = `h${node.level}` as "h1" | "h2" | "h3" | "h4" | "h5" | "h6";
      return (
        <Tag className={`md-h md-h${node.level}`}>
          <Inlines nodes={node.children} />
        </Tag>
      );
    }
    case "paragraph":
      return (
        <p className="md-p">
          <Inlines nodes={node.children} />
        </p>
      );
    case "code":
      return <CodeBlock lang={node.lang} code={node.code} />;
    case "blockquote":
      return (
        <blockquote className="md-quote">
          {node.blocks.map((b, i) => (
            <Block key={i} node={b} />
          ))}
        </blockquote>
      );
    case "list": {
      const ListTag = node.ordered ? "ol" : "ul";
      return (
        <ListTag className="md-list">
          {node.items.map((item, i) => (
            <li key={i}>
              <Inlines nodes={item} />
            </li>
          ))}
        </ListTag>
      );
    }
    case "table":
      return (
        <div className="md-table-wrap">
          <table className="md-table">
            <thead>
              <tr>
                {node.headers.map((h, i) => (
                  <th key={i}>
                    <Inlines nodes={h} />
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {node.rows.map((row, ri) => (
                <tr key={ri}>
                  {row.map((cell, ci) => (
                    <td key={ci}>
                      <Inlines nodes={cell} />
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      );
    case "hr":
      return <hr className="md-hr" />;
  }
}

function CodeBlock({ lang, code }: { lang: string; code: string }) {
  const [copied, setCopied] = useState(false);
  const tokens = useMemo(() => tokenizeCode(code, lang), [code, lang]);

  const copy = () => {
    void navigator.clipboard?.writeText(code).then(
      () => {
        setCopied(true);
        window.setTimeout(() => setCopied(false), 1600);
      },
      () => undefined
    );
  };

  return (
    <div className="md-code-block" data-code-lang={lang || "text"}>
      <div className="md-code-head">
        <span className="md-code-lang">{lang || "text"}</span>
        <button
          type="button"
          className="ghost md-copy-btn"
          data-action="copy-code"
          onClick={copy}
        >
          {copied ? "已复制" : "复制"}
        </button>
      </div>
      <pre className="md-code-pre">
        <code>
          {tokens.map((tok, idx) =>
            tok.kind === "plain" ? (
              <Fragment key={idx}>{tok.text}</Fragment>
            ) : (
              <span key={idx} className={`tok-${tok.kind}`}>
                {tok.text}
              </span>
            )
          )}
        </code>
      </pre>
    </div>
  );
}

function Inlines({ nodes }: { nodes: InlineNode[] }) {
  return (
    <>
      {nodes.map((node, i) => {
        switch (node.type) {
          case "text":
            return <Fragment key={i}>{node.text}</Fragment>;
          case "code":
            return (
              <code key={i} className="md-inline-code">
                {node.text}
              </code>
            );
          case "strong":
            return (
              <strong key={i}>
                <Inlines nodes={node.children} />
              </strong>
            );
          case "em":
            return (
              <em key={i}>
                <Inlines nodes={node.children} />
              </em>
            );
          case "del":
            return (
              <del key={i}>
                <Inlines nodes={node.children} />
              </del>
            );
          case "link":
            return (
              <a
                key={i}
                className="md-link"
                href={node.href}
                target="_blank"
                rel="noopener noreferrer"
                title={node.href}
                onClick={(e) => {
                  // Renderer denies external navigation under ADR-002; copy URL cleanly instead.
                  e.preventDefault();
                  void navigator.clipboard?.writeText(node.href).catch(() => undefined);
                }}
              >
                {node.label}
              </a>
            );
        }
      })}
    </>
  );
}
