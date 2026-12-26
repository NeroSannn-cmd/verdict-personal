// apps/web/lib/server-guard.js
//
// What is refused before Next sees a request (server.js). Next answers some
// requests itself, ahead of proxy.ts: it redirects odd paths, and fails on
// TRACE and on bad percent-encoding. Plain JavaScript, so that Node 20 runs it.

const LOCAL_HOST = /^(?:localhost|127\.0\.0\.1)(?::([0-9]{1,5}))?$/i;
const METHODS = new Set(["GET", "HEAD", "POST", "OPTIONS"]);

/**
 * @param {{ method?: string, url?: string, rawHeaders: string[] }} request
 * @param {number} port the port the server listens on
 * @returns {{ status: number, detail: string } | null}
 */
export function screen(request, port) {
  // From the raw list: request.headers keeps only the first of two.
  const hosts = request.rawHeaders.filter(
    (_, i, all) => i % 2 === 1 && all[i - 1]?.toLowerCase() === "host",
  );
  const match = hosts.length === 1 ? LOCAL_HOST.exec(hosts[0] ?? "") : null;
  if (!match || Number(match[1] ?? 80) !== port) {
    return { status: 400, detail: "host not allowed" };
  }
  if (!METHODS.has(request.method ?? "")) {
    return { status: 405, detail: "method not allowed" };
  }
  const path = (request.url ?? "").split("?")[0] ?? "";
  // An absolute URL ("GET http://host/") is what a proxy gets, not this server.
  if (!path.startsWith("/")) {
    return { status: 400, detail: "bad request target" };
  }
  try {
    decodeURIComponent(path);
  } catch {
    return { status: 400, detail: "bad request target" };
  }
  return null;
}
