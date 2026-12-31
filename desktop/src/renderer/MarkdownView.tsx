import { Component, Fragment, useMemo, useState, type ReactNode } from "react";
import { parseMarkdown, type BlockNode, type CodeToken, type InlineNode } from "./markdown";

/** Shows a text as it is written if it cannot be shown otherwise, and leaves all others alone. */
export class PlainOnError extends Component<{ text: string; children: ReactNode }, { hasFailed: boolean; text: string }> {
  state = { hasFailed: false, text: this.props.text };

  static getDerivedStateFromError(): { hasFailed: true } {
    return { hasFailed: true };
  }

  /** Another text, or more of it, gets another chance. */
  static getDerivedStateFromProps(
    props: { text: string },
    state: { hasFailed: boolean; text: string }
  ): Partial<{ hasFailed: boolean; text: string }> | null {
    return props.text === state.text ? null : { text: props.text, hasFailed: false };
  }

  render(): ReactNode {
    if (!this.state.hasFailed) return this.props.children;
    return (
      <pre className="md-plain" data-markdown-failed="true">
        {this.props.text}
      </pre>
    );
  }
}

/**
 * Pure React Markdown renderer with zero `dangerouslySetInnerHTML`.
 * Supports headings, paragraphs, lists, blockquotes, GFM tables, inline code,
 * syntax-highlighted fenced code blocks with one-click copy, and protocol-validated links.
 */
export function MarkdownView(props: { text: string; className?: string }) {
  return (
    <PlainOnError text={props.text}>
      <Markdown {...props} />
    </PlainOnError>
  );
}

function Markdown({ text, className = "" }: { text: string; className?: string }) {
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
      return <CodeBlock lang={node.lang} code={node.code} tokens={node.tokens} />;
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

function CodeBlock({ lang, code, tokens }: { lang: string; code: string; tokens: CodeToken[] }) {
  const [copied, setCopied] = useState(false);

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
        <span className="md-code-lang">{lang}</span>
        <button
          type="button"
          className="md-copy-btn"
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

/** The app opens no pages of others, so a link is copied. Its target is always to be seen. */
function Link({ href, label }: { href: string; label: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <a
      className="md-link"
      href={href}
      target="_blank"
      rel="noopener noreferrer"
      title={href}
      onClick={(e) => {
        e.preventDefault();
        void navigator.clipboard?.writeText(href).then(
          () => {
            setCopied(true);
            window.setTimeout(() => setCopied(false), 1600);
          },
          () => undefined
        );
      }}
    >
      {label}
      {copied && <span className="md-link-copied">已复制链接</span>}
    </a>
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
              <Link key={i} href={node.href} label={node.label} />
            );
        }
      })}
    </>
  );
}
