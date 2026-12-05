import { describe, expect, it } from "vitest";
import { descriptionOk, messageOk, normSubject, subjectOk } from "@/lib/rules";

describe("ticket field rules", () => {
  it("trims spaces/tabs from subject", () => expect(normSubject(" \tCable request  ")).toBe("Cable request"));
  it("subject 1-80 code points", () => {
    expect(subjectOk("x".repeat(80))).toBe(true);
    expect(subjectOk("x".repeat(81))).toBe(false);
    expect(subjectOk("🙂".repeat(80))).toBe(true);
    expect(subjectOk("🙂".repeat(81))).toBe(false);
    expect(subjectOk("  ")).toBe(false);
  });
  it("description 1-2000, not whitespace-only", () => {
    expect(descriptionOk("x".repeat(2000))).toBe(true);
    expect(descriptionOk("x".repeat(2001))).toBe(false);
    expect(descriptionOk(" \t\n ")).toBe(false);
  });
  it("message 1-1000 after CRLF normalization", () => {
    expect(messageOk("x".repeat(1000))).toBe(true);
    expect(messageOk("x".repeat(1001))).toBe(false);
    expect(messageOk("x".repeat(500) + "\r\n" + "x".repeat(499))).toBe(true);
  });
});
