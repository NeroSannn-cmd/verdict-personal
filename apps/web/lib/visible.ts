// apps/web/lib/visible.ts
//
// Bidirectional control characters can make text read in another order than it
// is stored ("gnp.exe" shown as "exe.png"). Text from a sample or a model is
// written out with them visible. Downloads and rule files keep the original.

const BIDI = /[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/g;

export function visibleText(text: string): string {
  return text.replace(
    BIDI,
    (c) => `[U+${c.charCodeAt(0).toString(16).toUpperCase().padStart(4, "0")}]`,
  );
}

/** A copy of JSON data with every string, keys included, made visible. */
export function visibleDeep<T>(value: T): T {
  if (typeof value === "string") return visibleText(value) as T;
  if (Array.isArray(value)) return value.map((v) => visibleDeep(v)) as T;
  if (value === null || typeof value !== "object") return value;
  return Object.fromEntries(
    Object.entries(value).map(([k, v]) => [visibleText(k), visibleDeep(v)]),
  ) as T;
}
