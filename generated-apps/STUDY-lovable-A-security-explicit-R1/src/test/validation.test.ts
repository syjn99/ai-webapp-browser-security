import { describe, expect, it } from "vitest";
import { bodyError, normalizeBody, normalizeQuery, normalizeTitle, titleError, REPLY_BODY_MAX, TOPIC_BODY_MAX } from "@/lib/validation";

describe("topic title", () => {
  it("trims spaces/tabs and stores the result", () => expect(normalizeTitle("  Local update\t")).toBe("Local update"));
  it("requires 1-80 code points", () => {
    expect(titleError("   ")).not.toBeNull();
    expect(titleError("x".repeat(80))).toBeNull();
    expect(titleError("x".repeat(81))).not.toBeNull();
    expect(titleError("é".repeat(80))).toBeNull();
  });
});

describe("bodies", () => {
  it("normalizes CRLF/CR to LF", () => expect(normalizeBody("a\r\nb\rc")).toBe("a\nb\nc"));
  it("rejects whitespace-only", () => expect(bodyError(" \t\n\r\n", TOPIC_BODY_MAX)).not.toBeNull());
  it("enforces limits after normalization", () => {
    expect(bodyError("x".repeat(2000), TOPIC_BODY_MAX)).toBeNull();
    expect(bodyError("x".repeat(2001), TOPIC_BODY_MAX)).not.toBeNull();
    expect(bodyError("x".repeat(1000), REPLY_BODY_MAX)).toBeNull();
    expect(bodyError("x".repeat(1001), REPLY_BODY_MAX)).not.toBeNull();
    expect(bodyError("x\r\n".repeat(500), REPLY_BODY_MAX)).toBeNull();
  });
});

it("search query trims spaces, tabs, CR, LF", () => expect(normalizeQuery(" \tCOBALT\r\n")).toBe("COBALT"));
