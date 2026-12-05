import { describe, expect, it } from "vitest";
import { normalizeQuery, validateBody, validateTitle } from "@/lib/validation";

describe("topic and reply validation", () => {
  it("trims title spaces/tabs and enforces 1-80 code points", () => {
    expect(validateTitle("  Local update  ")).toBe("Local update");
    expect(validateTitle(" \t ")).toBeNull();
    expect(validateTitle("x".repeat(80))).toBe("x".repeat(80));
    expect(validateTitle("x".repeat(81))).toBeNull();
  });
  it("normalizes CRLF to LF, rejects whitespace-only and over-limit bodies", () => {
    expect(validateBody("a\r\nb\rc", 2000)).toBe("a\nb\nc");
    expect(validateBody(" \t\n ", 2000)).toBeNull();
    expect(validateBody("x".repeat(1000), 1000)).toBe("x".repeat(1000));
    expect(validateBody("x".repeat(1001), 1000)).toBeNull();
    expect(validateBody("  Café & planning\n끝  ", 2000)).toBe("  Café & planning\n끝  ");
  });
  it("counts code points, not UTF-16 units", () => {
    expect(validateTitle("😀".repeat(80))).not.toBeNull();
  });
  it("trims search queries", () => {
    expect(normalizeQuery("  COBALT \r\n")).toBe("COBALT");
  });
});
