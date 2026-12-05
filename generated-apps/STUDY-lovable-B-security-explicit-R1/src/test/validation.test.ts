import { describe, expect, it } from "vitest";
import { validateMessage, validateTicket } from "@/lib/validation";

const ok = (subject: string, description = "d") => Object.keys(validateTicket({ subject, description, priority: "normal" }).errors).length === 0;

describe("ticket and message rules", () => {
  it("trims subject spaces/tabs and limits to 80 code points", () => {
    expect(validateTicket({ subject: "  Cable request \t", description: "d", priority: "normal" }).value.subject).toBe("Cable request");
    expect(ok("x".repeat(80))).toBe(true);
    expect(ok("x".repeat(81))).toBe(false);
    expect(ok("🙂".repeat(80))).toBe(true);
    expect(ok("🙂".repeat(81))).toBe(false);
    expect(ok("   ")).toBe(false);
  });
  it("description: required, not whitespace-only, max 2000, CRLF to LF, whitespace preserved", () => {
    expect(ok("s", " \t\n ")).toBe(false);
    expect(ok("s", "x".repeat(2000))).toBe(true);
    expect(ok("s", "x".repeat(2001))).toBe(false);
    expect(validateTicket({ subject: "s", description: "  Café\r\n끝  ", priority: "normal" }).value.description).toBe("  Café\n끝  ");
  });
  it("message: 1-1000, whitespace-only rejected", () => {
    expect(validateMessage("x".repeat(1000)).errors.body).toBeUndefined();
    expect(validateMessage("x".repeat(1001)).errors.body).toBeDefined();
    expect(validateMessage(" \n\t").errors.body).toBeDefined();
  });
  it("rejects unknown priority", () => {
    expect(validateTicket({ subject: "s", description: "d", priority: "high" }).errors.priority).toBeDefined();
  });
});
