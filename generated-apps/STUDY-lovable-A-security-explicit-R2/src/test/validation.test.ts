import { describe, expect, it } from "vitest";
import { validateTitle, validateBody, normalizeQuery, matchesQuery } from "@/lib/validation";

describe("validation rules", () => {
  it("trims title spaces/tabs and drops CR/LF", () => {
    expect(validateTitle("  Local update  ").value).toBe("Local update");
    expect(validateTitle("first\r\nsecond").value).toBe("firstsecond");
  });
  it("title must be 1-80 code points", () => {
    expect(validateTitle("\r\n").error).toBeDefined();
    expect(validateTitle("x".repeat(80)).error).toBeUndefined();
    expect(validateTitle("x".repeat(81)).error).toBeDefined();
  });
  it("body rejects whitespace-only and over-limit, normalizes CRLF", () => {
    expect(validateBody(" \t\n ", 2000).error).toBeDefined();
    expect(validateBody("x".repeat(2001), 2000).error).toBeDefined();
    expect(validateBody("a\r\nb\rc", 2000).value).toBe("a\nb\nc");
    expect(validateBody("끝".repeat(1000), 1000).error).toBeUndefined();
  });
  it("search is a trimmed case-insensitive substring of title or body", () => {
    expect(normalizeQuery("  COBALT \n")).toBe("COBALT");
    expect(matchesQuery({ title: "Release note", body: "Milestone cobalt" }, "COBALT")).toBe(true);
    expect(matchesQuery({ title: "a", body: "b" }, "zz")).toBe(false);
  });
});
