import assert from "node:assert/strict";
import { test } from "node:test";

import { staticFindings } from "./findings.ts";

const text = (report: Parameters<typeof staticFindings>[0]) =>
  staticFindings(report)
    .flatMap((g) => g.rows.map((r) => `${g.title} | ${r.label}: ${r.values.join(", ")}`))
    .join("\n");

test("nothing found gives no groups", () => {
  assert.deepEqual(staticFindings({ errors: [] }), []);
  assert.deepEqual(staticFindings({ errors: [], pe: null, ole: null, pdf: null, yara_hits: [], behavior_markers: [] }), []);
});

test("YARA rules and behaviour strings are listed", () => {
  const shown = text({
    errors: [],
    yara_hits: [{ rule: "PowerShell_DownloadString", meta: { severity: "med" } }, { rule: "Other" }],
    behavior_markers: ["downloadstring", "vssadmin delete shadows"],
  });
  assert.match(shown, /YARA.*PowerShell_DownloadString \(med\), Other/);
  assert.match(shown, /downloadstring, vssadmin delete shadows/);
});

test("PDF actions are named", () => {
  const shown = text({
    errors: [],
    pdf: { page_count: 3, has_javascript: true, has_open_action: true, embedded_filenames: ["a.exe"] },
  });
  assert.match(shown, /JavaScript: found/);
  assert.match(shown, /Runs on open: found/);
  assert.match(shown, /Launch action: not found/);
  assert.match(shown, /a\.exe/);
  assert.match(shown, /Pages: 3/);
});

test("Office macros and external targets are named", () => {
  const shown = text({
    errors: [],
    ole: {
      has_macros: true,
      macro_count: 2,
      autoexec_triggers: ["autoopen"],
      suspicious_patterns: ["shell"],
      external_relationships: ["http://example.com/t.dotm"],
    },
  });
  assert.match(shown, /Macros: 2 modules/);
  assert.match(shown, /autoopen/);
  assert.match(shown, /shell/);
  assert.match(shown, /http:\/\/example\.com\/t\.dotm/);
});

test("an unread Office file is not said to have no macros", () => {
  assert.match(text({ errors: [], ole: { has_macros: false } }), /Macros: none found/);
  const unread = text({ errors: ["office: embedded macro parts too large; macro scan skipped"], ole: { has_macros: false } });
  assert.match(unread, /Macros: none read; see the analysis warnings/);
  assert.doesNotMatch(unread, /none found/);
});

test("a program's signer is called claimed unless the signature verified", () => {
  const pe = {
    signed: true,
    signer: "Example Corp",
    signature_status: "chain-untrusted",
    suspicious_imports: ["VirtualAlloc"],
    sections: [{ name: ".text", entropy: 6.1 }, { name: ".x", entropy: 7.0 }],
  };
  const shown = text({ errors: [], pe });
  assert.match(shown, /not verified \(chain-untrusted\), claimed signer Example Corp/);
  assert.match(shown, /VirtualAlloc/);
  assert.match(shown, /\.x \(7\)/);
  assert.doesNotMatch(shown, /\.text/);
  assert.match(text({ errors: [], pe: { ...pe, signature_verified: true } }), /verified, signer Example Corp/);
  assert.match(text({ errors: [], pe: { signed: false } }), /Signature: none embedded/);
});
