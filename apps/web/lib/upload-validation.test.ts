import assert from "node:assert/strict";
import { test } from "node:test";

import { MAX_UPLOAD_BYTES, validateUpload } from "./upload-validation.ts";

const file = (size: number, name = "a.bin", type = "") => ({ size, name, type }) as File;

test("takes exactly the largest size the API takes, and no more", () => {
  assert.equal(MAX_UPLOAD_BYTES, 25 * 1024 * 1024);
  assert.ok(validateUpload(file(MAX_UPLOAD_BYTES)).ok);
  assert.ok(!validateUpload(file(MAX_UPLOAD_BYTES + 1)).ok);
});

test("refuses an empty file and takes one byte", () => {
  assert.ok(!validateUpload(file(0)).ok);
  assert.ok(validateUpload(file(1)).ok);
});

// The API takes any file type; these are what Windows browsers report.
for (const type of ["application/x-zip-compressed", "image/png", "application/x-bat"]) {
  test(`does not refuse the type ${type}`, () => {
    assert.ok(validateUpload(file(10, "a", type)).ok);
  });
}

test("the message for one byte too many does not contradict itself", () => {
  const result = validateUpload(file(MAX_UPLOAD_BYTES + 1));
  assert.ok(!result.ok);
  assert.equal(result.reason, "File is 26,214,401 bytes. Max is 26,214,400 bytes (25 MiB).");
});
