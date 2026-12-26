import assert from "node:assert/strict";
import { test } from "node:test";

import { visibleDeep, visibleText } from "./visible.ts";

const CONTROLS = [0x61c, 0x200e, 0x200f, 0x202a, 0x202b, 0x202c, 0x202d, 0x202e, 0x2066, 0x2067, 0x2068, 0x2069];

test("every bidirectional control is written out", () => {
  for (const code of CONTROLS) {
    const hex = code.toString(16).toUpperCase().padStart(4, "0");
    assert.equal(visibleText(`a${String.fromCharCode(code)}b`), `a[U+${hex}]b`);
  }
});

test("the characters beside them, and ordinary text, are unchanged", () => {
  const ordinary = "abc \u05d0\u0627 \u200d \u2029 \u202f \u2065 \u206a [U+202E]";
  assert.equal(visibleText(ordinary), ordinary);
});

test("strings, keys and nested values are all covered", () => {
  assert.deepEqual(visibleDeep({ "k\u202e": ["v\u202e", 1, null, true, { x: "\u2066" }] }), {
    "k[U+202E]": ["v[U+202E]", 1, null, true, { x: "[U+2066]" }],
  });
});
