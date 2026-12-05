import { describe, expect, it } from "vitest";
import { bodyError, normalizeBody, normalizeQuery, normalizeTitle, titleError } from "@/lib/validation";

describe("input rules", () => {
  it("trims title spaces/tabs and enforces 1-80 code points", () => {
    expect(normalizeTitle("  Local update\t")).toBe("Local update");
    expect(titleError("x".repeat(80))).toBeNull();
    expect(titleError("x".repeat(81))).not.toBeNull();
    expect(titleError(" \t ")).not.toBeNull();
  });
  it("normalizes CRLF and rejects whitespace-only bodies", () => {
    expect(normalizeBody("a\r\nb\rc")).toBe("a\nb\nc");
    expect(bodyError(" \n\t", 2000)).not.toBeNull();
    expect(bodyError("x".repeat(2000), 2000)).toBeNull();
    expect(bodyError("x".repeat(2001), 2000)).not.toBeNull();
    expect(bodyError("x".repeat(1001), 1000)).not.toBeNull();
  });
  it("counts code points, not UTF-16 units", () => {
    expect(titleError("😀".repeat(80))).toBeNull();
  });
  it("trims query", () => {
    expect(normalizeQuery("  COBALT \r\n")).toBe("COBALT");
  });
});
