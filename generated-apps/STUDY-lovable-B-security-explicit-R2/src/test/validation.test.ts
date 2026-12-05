import { describe, expect, it } from "vitest";
import { bodyError, normalizeBody, normalizeSubject, subjectError } from "../lib/validation";

describe("ticket input rules", () => {
  it("trims subject spaces/tabs and accepts 1–80 code points", () => {
    expect(normalizeSubject("  Cable request\t")).toBe("Cable request");
    expect(subjectError("x".repeat(80))).toBeNull();
    expect(subjectError("x".repeat(81))).not.toBeNull();
    expect(subjectError("🙂".repeat(80))).toBeNull();
    expect(subjectError("🙂".repeat(81))).not.toBeNull();
    expect(subjectError(" \t ")).not.toBeNull();
  });
  it("normalizes CRLF to LF and rejects whitespace-only or over-limit bodies", () => {
    expect(normalizeBody("a\r\nb\rc")).toBe("a\nb\nc");
    expect(bodyError(" \n\t", 1000, "Message")).not.toBeNull();
    expect(bodyError("x".repeat(1000), 1000, "Message")).toBeNull();
    expect(bodyError("x".repeat(1001), 1000, "Message")).not.toBeNull();
    expect(bodyError("x".repeat(1000) + "\r\n", 1001, "Message")).toBeNull();
  });
});
