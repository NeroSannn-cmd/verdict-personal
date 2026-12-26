// Model text is hostile: the sample can steer what the model writes.
import assert from "node:assert/strict";
import { test } from "node:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

import { Markdown } from "./markdown.ts";

/** The rendered markdown, without the component's own <style> block. */
function render(content: string): string {
  return renderToStaticMarkup(createElement(Markdown, { content })).replace(
    /<style>[\s\S]*<\/style>/,
    "",
  );
}

/** Every attribute that could run code or fetch something. */
const ACTIVE = /<(a|img|script|iframe|object|embed|form|svg|link|meta)\b|<[^<>]*\s(href|src|srcset|on\w+)=/i;

test("ordinary markdown still renders", () => {
  const html = render("## TL;DR\n\n**bold** and `code`\n\n| a | b |\n|---|---|\n| 1 | 2 |\n");
  assert.match(html, /<h2>TL;DR<\/h2>/);
  assert.match(html, /<strong>bold<\/strong>/);
  assert.match(html, /<code>code<\/code>/);
  assert.match(html, /<table>/);
});

test("raw HTML never becomes elements", () => {
  const html = render(
    'x <script>alert(1)</script> <img src=x onerror=alert(1)>\n\n<iframe src="https://example.com"></iframe>',
  );
  assert.doesNotMatch(html, ACTIVE);
  assert.doesNotMatch(html, /<script|onerror/);
  assert.match(html, /<p>x /); // the text around it survives
});

for (const [name, markdown] of [
  ["remote image", "![beacon](https://example.com/p.png)"],
  ["protocol-relative image", "![x](//example.com/p.png)"],
  ["reference image", "![x][r]\n\n[r]: https://example.com/p.png"],
  ["data image", "![x](data:image/png;base64,AAAA)"],
  ["javascript link", "[go](javascript:alert(1))"],
  ["mixed-case, entity-encoded javascript link", "[go](JaVaScRiPt&#58;alert(1))"],
  ["data link", "[go](data:text/html;base64,PHNjcmlwdD4=)"],
  ["angle javascript autolink", "<javascript:alert(1)>"],
  ["reference javascript link", "[go][r]\n\n[r]: javascript:alert(1)"],
  ["relative link into the app", "[go](/api/proxy/v1/reports/x)"],
  ["web link", "[vendor advisory](https://example.com/a)"],
  ["bare URL autolink", "see http://203.0.113.7/payload.exe now"],
  ["footnote", "a[^1]\n\n[^1]: note"],
] as const) {
  test(`no link, image or other active content: ${name}`, () => {
    assert.doesNotMatch(render(markdown), ACTIVE);
  });
}

test("a web link keeps its text and shows where it pointed", () => {
  const html = render("[vendor advisory](https://example.com/a)");
  assert.match(html, /vendor advisory \(https:\/\/example\.com\/a\)/);
});

test("a bare URL is shown once", () => {
  const html = render("see http://203.0.113.7/p now");
  assert.equal(html.split("203.0.113.7").length, 2);
});

test("an image keeps only its alt text", () => {
  const html = render("![beacon](https://example.com/p.png)");
  assert.match(html, /\[image: beacon\]/);
  assert.doesNotMatch(html, /example\.com/);
});

test("boundary: empty content renders an empty block", () => {
  assert.equal(render(""), '<div class="verdict-md"></div>');
});

test("link text that only ends like the address does not hide it", () => {
  const html = render("[example.com](https://not-example.com)");
  assert.match(html, /example\.com \(https:\/\/not-example\.com\)/);
});

test("a www autolink is shown once", () => {
  assert.equal(render("see www.example.com now").split("example.com").length, 2);
});

test("bidirectional controls in model text are written out, however they are spelled", () => {
  const html = render(
    "a \u202egnp.exe &#x202E;b &rlm;c `\u2066d` ![e\u202e](x.png) [f](http://example.com/\u202e)\n\n```\n\u202eg\n```",
  );
  assert.doesNotMatch(html, /[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/);
  assert.match(html, /\[U\+202E\]gnp\.exe \[U\+202E\]b \[U\+200F\]c/);
});
