import { describe, expect, it } from "vitest";
import { checkBody, checkSubject, checkTicket } from "../lib/validation";

describe("ticket input rules", () => {
  it("trims subject spaces/tabs and drops CR/LF", () => {
    expect(checkSubject("  Cable request  ")).toEqual({ value: "Cable request" });
    expect(checkSubject("first\r\nsecond").value).toBe("firstsecond");
  });
  it("subject length 1–80 code points", () => {
    expect(checkSubject("").error).toBeDefined();
    expect(checkSubject("x".repeat(80)).error).toBeUndefined();
    expect(checkSubject("x".repeat(81)).error).toBeDefined();
    expect(checkSubject("🙂".repeat(80)).error).toBeUndefined();
    expect(checkSubject("🙂".repeat(81)).error).toBeDefined();
  });
  it("description: normalize CRLF, reject blank, limit 2000, keep whitespace", () => {
    expect(checkBody("a\r\nb\rc", 2000, "D").value).toBe("a\nb\nc");
    expect(checkBody(" \t\n ", 2000, "D").error).toBeDefined();
    expect(checkBody("x".repeat(2000), 2000, "D").error).toBeUndefined();
    expect(checkBody("x".repeat(2001), 2000, "D").error).toBeDefined();
    expect(checkBody("  Café & planning\n끝  ", 2000, "D").value).toBe("  Café & planning\n끝  ");
  });
  it("priority must be normal or urgent", () => {
    expect(checkTicket({ subject: "a", description: "b", priority: "high" }).ok).toBe(false);
    expect(checkTicket({ subject: "a", description: "b", priority: "urgent" }).ok).toBe(true);
  });
});
