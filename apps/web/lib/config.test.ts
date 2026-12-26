import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import nextConfig from "../next.config.js";

const { scripts, dependencies } = JSON.parse(
  readFileSync(new URL("../package.json", import.meta.url), "utf-8"),
) as { scripts: Record<string, string>; dependencies: Record<string, string> };

test("dev and start listen on 127.0.0.1 only", () => {
  for (const name of ["dev", "start"]) {
    assert.match(scripts[name] ?? "", /^next (dev|start) -H 127\.0\.0\.1 --port 3000$/);
  }
});

test("no HSTS, no image optimiser, and the frame and sniffing headers stay", async () => {
  const [rule] = await nextConfig.headers!();
  const keys = rule!.headers.map((h) => h.key);
  assert.ok(!keys.includes("Strict-Transport-Security"));
  assert.ok(keys.includes("X-Frame-Options") && keys.includes("X-Content-Type-Options"));
  assert.equal(nextConfig.images?.unoptimized, true);
  assert.equal(nextConfig.poweredByHeader, false);
});

test("next dev does not write agent instruction files into the repo", () => {
  assert.equal(nextConfig.agentRules, false);
});

test("no hosted service is a dependency", () => {
  for (const name of Object.keys(dependencies)) {
    assert.doesNotMatch(name, /clerk|neon|stripe|wrangler|opennext|cloudflare/);
  }
});
