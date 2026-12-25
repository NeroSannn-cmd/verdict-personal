// apps/web/lib/upload-validation.ts
//
// Client-side defensive validation for the /analyze uploader.
//
// The backend re-validates everything by magic bytes and a stricter MIME
// allowlist — this module exists purely to fail fast in the browser so
// the user gets immediate feedback without round-tripping a 50 MiB blob.
// NEVER treat these checks as authoritative.

export const MAX_UPLOAD_BYTES = 25 * 1024 * 1024; // 25 MiB — must match apps/api

// Browser-reported MIME prefixes the backend will accept. If the
// browser couldn't sniff the type (empty string), we allow it through
// and let the server-side magic-byte sniff make the call.
export const ALLOWED_MIME_PREFIXES: readonly string[] = [
  "application/octet-stream",
  "application/x-msdownload",
  "application/x-dosexec",
  "application/pdf",
  "application/vnd.openxmlformats-officedocument",
  "application/msword",
  "application/vnd.ms-excel",
  "application/vnd.ms-powerpoint",
  "application/zip",
  "text/",
] as const;

export type UploadValidationResult =
  | { ok: true }
  | { ok: false; reason: string };

/**
 * Validate a File before upload.
 *
 * Returns `{ ok: true }` on success, or `{ ok: false, reason }` with a
 * human-readable rejection string. Server re-validates by magic bytes,
 * size, and a stricter allowlist — never treat a true result as a
 * security guarantee.
 */
export function validateUpload(file: File): UploadValidationResult {
  // Size cap — fail fast before we upload anything.
  if (file.size > MAX_UPLOAD_BYTES) {
    const mib = (file.size / (1024 * 1024)).toFixed(1);
    return {
      ok: false,
      reason: `File is ${mib} MiB. Max is 25 MiB.`,
    };
  }
  if (file.size === 0) {
    return { ok: false, reason: "File is empty." };
  }

  // Filename safety: reject XSS / null-byte / empty-after-trim cases.
  const name = (file.name ?? "").trim();
  if (name.length === 0) {
    return { ok: false, reason: "Filename is empty." };
  }
  if (name.includes("<") || name.includes(">") || name.includes("\0")) {
    return {
      ok: false,
      reason: "Filename contains forbidden characters.",
    };
  }

  // MIME allowlist (best-effort — server is authoritative).
  // Empty file.type means the browser couldn't sniff; allow it and let
  // the server's magic-byte check decide.
  const mime = (file.type ?? "").toLowerCase();
  if (mime.length > 0) {
    const matched = ALLOWED_MIME_PREFIXES.some((prefix) =>
      mime.startsWith(prefix),
    );
    if (!matched) {
      return {
        ok: false,
        reason: `File type ${mime} is not accepted. Upload an executable, document, archive, or text file.`,
      };
    }
  }

  return { ok: true };
}
