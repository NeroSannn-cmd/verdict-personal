// apps/web/lib/markdown.tsx
//
// Safe markdown renderer for LLM-generated content.
//
// Threat model: LLM output is treated as untrusted. We pass it through
// react-markdown + remark-gfm with rehype-sanitize using the default
// schema — no inline scripts, no `javascript:` hrefs, no <style>.
//
// Verdict doesn't ship Tailwind. Prose-style typography is implemented
// here via a colocated style block keyed off the component's root class
// so it doesn't bleed into the rest of the app.

import * as React from "react";
import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";
import rehypeSanitize from "rehype-sanitize";

export interface MarkdownProps {
  content: string;
  className?: string;
}

export function Markdown({ content, className }: MarkdownProps): React.JSX.Element {
  const rootClass = ["verdict-md", className].filter(Boolean).join(" ");
  return (
    <div className={rootClass}>
      <ReactMarkdown
        remarkPlugins={[remarkGfm]}
        rehypePlugins={[rehypeSanitize]}
      >
        {content}
      </ReactMarkdown>
      <style>{markdownStyles}</style>
    </div>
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
.verdict-md a {
  color: var(--accent);
  text-decoration: underline;
  text-decoration-color: rgba(127, 219, 255, 0.35);
}
.verdict-md a:hover {
  color: var(--accent-hover);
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
  overflow-x: auto;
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
