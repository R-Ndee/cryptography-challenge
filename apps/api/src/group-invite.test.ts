import { describe, expect, it } from "vitest";
import { createJoinCode, hashJoinCode } from "./group-invite.js";

describe("group invite codes", () => {
  it("generates unpadded Base64URL codes with 96 bits of random entropy", () => {
    const code = createJoinCode();
    expect(code).toMatch(/^[A-Za-z0-9_-]{16}$/);
    expect(Buffer.from(code, "base64url")).toHaveLength(12);
  });

  it("stores a one-way hash and gives a regenerated code a different hash", () => {
    const previousCode = createJoinCode();
    const regeneratedCode = createJoinCode();
    const previousHash = hashJoinCode(previousCode);
    const regeneratedHash = hashJoinCode(regeneratedCode);

    expect(previousHash).toMatch(/^[a-f0-9]{64}$/);
    expect(previousHash).not.toBe(previousCode);
    expect(regeneratedHash).not.toBe(previousHash);
  });
});
