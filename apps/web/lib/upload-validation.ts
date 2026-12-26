// apps/web/lib/upload-validation.ts
//
// Checks made in the browser so that an obviously bad file fails at once. The
// API checks size itself and takes any file type.

export const MAX_UPLOAD_BYTES = 25 * 1024 * 1024; // 25 MiB, as in apps/api

export type UploadValidationResult =
  | { ok: true }
  | { ok: false; reason: string };

export function validateUpload(file: File): UploadValidationResult {
  if (file.size > MAX_UPLOAD_BYTES) {
    // Exact counts: rounded to MiB, one byte over reads as "25.0, max is 25".
    const bytes = (n: number) => n.toLocaleString("en-US");
    const reason = `File is ${bytes(file.size)} bytes. Max is ${bytes(MAX_UPLOAD_BYTES)} bytes (25 MiB).`;
    return { ok: false, reason };
  }
  if (file.size === 0) {
    return { ok: false, reason: "File is empty." };
  }
  return { ok: true };
}
