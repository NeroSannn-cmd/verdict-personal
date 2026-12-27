// apps/web/lib/markdown.ts
//
// Markdown renderer for model-written text, which is hostile: the sample can
// steer what the model writes. The output holds no element that runs code,
// fetches anything or navigates:
//   - raw HTML is dropped by rehype-sanitize (there is no rehype-raw);
//   - an image is replaced by its alt text;
//   - a link is replaced by its text, followed by the web address it named, so a
//     URL taken from a sample can be read and copied but not clicked.
//
// Written with createElement, not JSX, so that `node --test` can load it.

import { createElement, type ReactElement, type ReactNode } from "react";
import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";
import rehypeSanitize from "rehype-sanitize";

import { visibleText } from "./visible.ts";

export interface MarkdownProps {
  content: string;
  className?: string;
}

function textOf(node: ReactNode): string {
  if (typeof node === "string" || typeof node === "number") return String(node);
  return Array.isArray(node) ? node.map(textOf).join("") : "";
}

function InertLink({ href, children }: { href?: string; children?: ReactNode }): ReactElement {
  const text = textOf(children);
  // Only a web address is worth showing, and not twice for a bare URL.
  const shown =
    href && /^https?:\/\//i.test(href) && href !== text && href !== `http://${text}`;
  return createElement("span", null, children, shown ? ` (${href})` : null);
}

function InertImage({ alt }: { alt?: string }): ReactElement {
  return createElement("span", null, alt ? `[image: ${alt}]` : "[image]");
}

interface HastNode {
  value?: string;
  properties?: Record<string, unknown>;
  children?: HastNode[];
}

// On the parsed tree, not the source, so that "&#x202E;" is caught too.
function showBidi() {
  return function walk(node: HastNode): void {
    if (typeof node.value === "string") node.value = visibleText(node.value);
    for (const [key, value] of Object.entries(node.properties ?? {})) {
      if (typeof value === "string") node.properties![key] = visibleText(value);
    }
    node.children?.forEach(walk);
  };
}

const components = { a: InertLink, img: InertImage };

export function Markdown({ content, className }: MarkdownProps): ReactElement {
  const rootClass = ["verdict-md", className].filter(Boolean).join(" ");
  return createElement(
    "div",
    { className: rootClass },
    createElement(
      ReactMarkdown,
      { remarkPlugins: [remarkGfm], rehypePlugins: [rehypeSanitize, showBidi], components },
      content,
    ),
    createElement("style", null, markdownStyles),
  );
}

const markdownStyles = `
.verdict-md {
  color: var(--fg);
  font-size: 0.95rem;
  line-height: 1.6;
}
.verdict-md h1,
.verdict-md h2,
.verdict-md h3,
.verdict-md h4 {
  color: var(--fg);
  font-weight: 600;
  letter-spacing: -0.01em;
  margin: 1.4em 0 0.5em;
  line-height: 1.25;
}
.verdict-md h1 { font-size: 1.5rem; }
.verdict-md h2 { font-size: 1.25rem; }
.verdict-md h3 { font-size: 1.05rem; }
.verdict-md h4 { font-size: 0.95rem; }
.verdict-md p {
  margin: 0.75em 0;
  color: var(--fg-dim);
}
.verdict-md ul,
.verdict-md ol {
  padding-left: 1.4em;
  margin: 0.6em 0;
  color: var(--fg-dim);
}
.verdict-md li {
  margin: 0.25em 0;
}
.verdict-md code {
  font-family: var(--font-geist-mono), ui-monospace, monospace;
  font-size: 0.85em;
  background: var(--bg-soft);
  padding: 0.12em 0.35em;
  border-radius: 4px;
  border: 1px solid var(--border);
  color: var(--fg);
}
.verdict-md pre {
  background: var(--bg-soft);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 0.85rem 1rem;
  white-space: pre-wrap;
  overflow-wrap: anywhere;
  margin: 0.85em 0;
}
.verdict-md pre code {
  background: transparent;
  padding: 0;
  border: 0;
  font-size: 0.85rem;
}
.verdict-md blockquote {
  border-left: 2px solid var(--accent);
  background: var(--accent-soft);
  padding: 0.6rem 1rem;
  margin: 0.85em 0;
  color: var(--fg);
  border-radius: 0 6px 6px 0;
}
.verdict-md table {
  border-collapse: collapse;
  width: 100%;
  margin: 0.85em 0;
  font-size: 0.9rem;
}
.verdict-md th,
.verdict-md td {
  border: 1px solid var(--border);
  padding: 0.45rem 0.7rem;
  text-align: left;
}
.verdict-md th {
  background: var(--bg-soft);
  color: var(--fg);
  font-weight: 600;
}
.verdict-md hr {
  border: 0;
  border-top: 1px solid var(--border);
  margin: 1.5em 0;
}
.verdict-md strong {
  color: var(--fg);
  font-weight: 600;
}
`;
