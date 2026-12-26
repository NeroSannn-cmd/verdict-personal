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
    const mib = (file.size / (1024 * 1024)).toFixed(1);
    return { ok: false, reason: `File is ${mib} MiB. Max is 25 MiB.` };
  }
  if (file.size === 0) {
    return { ok: false, reason: "File is empty." };
  }
  return { ok: true };
}
