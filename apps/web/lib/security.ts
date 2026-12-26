// apps/web/lib/security.ts
//
// What keeps the web server private to this machine, together with the 127.0.0.1
// bind, and the Content-Security-Policy of its pages.
//
// There are no accounts. So the server refuses a foreign Host (a web page that
// re-points its own name at 127.0.0.1) and a foreign Origin (any web page can
// POST a form to localhost). The API cannot do the first for us: it only ever
// sees the Host of the request the proxy makes.

const LOCAL_HOST = /^(?:localhost|127\.0\.0\.1)(?::([0-9]{1,5}))?$/;

export interface Refusal {
  status: 400 | 403;
  detail: string;
}

export function refuse(headers: Headers): Refusal | null {
  const host = (headers.get("host") ?? "").toLowerCase();
  const match = LOCAL_HOST.exec(host);
  if (!match || Number(match[1] ?? 0) > 65535) {
    return { status: 400, detail: "host not allowed" };
  }
  // No Origin: not a cross-origin request from a page (a navigation, or curl).
  const origin = headers.get("origin");
  if (origin !== null && origin !== `http://${host}`) {
    return { status: 403, detail: "origin not allowed" };
  }
  return null;
}

export function buildCsp(nonce: string, dev: boolean): string {
  return [
    "default-src 'self'",
    // React's development build uses eval.
    `script-src 'self' 'nonce-${nonce}'${dev ? " 'unsafe-eval'" : ""}`,
    // The pages style elements inline; a nonce cannot cover style attributes.
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data:",
    "font-src 'self'",
    "connect-src 'self'",
    "frame-src 'none'",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ].join("; ");
}
