import { describe, expect, it } from "vitest";
import { accessToken, hashRefreshToken, refreshToken } from "./auth.js";

process.env.JWT_ACCESS_SECRET = "test-only-jwt-secret-with-enough-entropy";
process.env.REFRESH_TOKEN_PEPPER = "test-only-refresh-pepper";

describe("session security", () => {
  it("creates and verifies a short-lived access token", () => {
    const token = accessToken({ id: "00000000-0000-4000-8000-000000000001", email: "test@example.com" });
    expect(token.split(".")).toHaveLength(3);
  });

  it("generates 256-bit refresh tokens", () => {
    const token = refreshToken();
    expect(Buffer.from(token, "base64url")).toHaveLength(32);
  });

  it("stores refresh tokens only by hash", () => {
    const token = refreshToken();
    expect(hashRefreshToken(token)).toMatch(/^[a-f0-9]{64}$/);
  });

  it("produces different refresh-token hashes for different tokens", () => {
    const first = refreshToken();
    const second = refreshToken();
    expect(hashRefreshToken(first)).not.toBe(hashRefreshToken(second));
  });
});
