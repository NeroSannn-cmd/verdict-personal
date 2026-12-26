// apps/web/server.js
//
// Serves the built web app on 127.0.0.1: `node server.js [--port N]`.
// The same as `next start`, with lib/server-guard.js in front.

import { createServer } from "node:http";
import process from "node:process";
import { fileURLToPath } from "node:url";

import { screen } from "./lib/server-guard.js";

const HOST = "127.0.0.1";

const args = process.argv.slice(2);
const value = args.length === 0 ? "3000" : args[1];
const port = Number(value);
if (!(args.length === 0 || (args.length === 2 && args[0] === "--port")) || !/^[0-9]{1,5}$/.test(value ?? "") || port < 1 || port > 65535) {
  console.error("Usage: node server.js [--port N]");
  process.exit(2);
}

// Set before Next is loaded: it reads this on import.
Object.assign(process.env, { NODE_ENV: "production" });
const { default: next } = await import("next");

const app = next({
  dev: false,
  hostname: HOST,
  port,
  dir: fileURLToPath(new URL(".", import.meta.url)),
});
await app.prepare();
const handle = app.getRequestHandler();

const server = createServer((request, response) => {
  const refusal = screen(request, port);
  if (refusal) {
    response.writeHead(refusal.status, {
      "content-type": "application/json",
      "x-content-type-options": "nosniff",
      connection: "close",
    });
    response.end(JSON.stringify({ detail: refusal.detail }));
    return;
  }
  void handle(request, response);
});

// Nothing here speaks WebSocket. Left alone, such a connection stays open.
server.on("upgrade", (_request, socket) => socket.destroy());

server.listen(port, HOST, () => console.log(`Web app on http://${HOST}:${port}`));
