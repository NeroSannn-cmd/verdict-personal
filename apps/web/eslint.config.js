import { nextJsConfig } from "@repo/eslint-config/next-js";

/**
 * Ignore generated build output. A bare `eslint .` would otherwise crawl the
 * gitignored worker bundle in `.open-next/` (and Next's `.next/`) and emit
 * ~48k warnings from machine-generated code — noise that buries real source
 * warnings and makes the lint signal useless in the dev loop. These dirs are
 * never hand-edited; linting them has no value. (The shared base config
 * already ignores `dist/**`; these two are Next/OpenNext-specific so they
 * live here, in the only app that produces them.)
 *
 * A flat-config object with ONLY an `ignores` key is a global ignore — it
 * applies to every other config block, not just files this block matches.
 *
 * @type {import("eslint").Linter.Config[]}
 */
export default [
  { ignores: [".open-next/**", ".next/**"] },
  ...nextJsConfig,
];
