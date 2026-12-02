import { describe, expect, it } from "vitest";
import { canFetchOwnEpochWrap, hasActiveMembership, hasCompleteActiveMemberWraps, hasRevokedMembership } from "./group-access.js";

describe("group access revocation policy", () => {
  const active = { userId: "member-a", removedAt: null };
  const revoked = { userId: "member-a", removedAt: new Date("2026-12-02T00:00:00Z") };

  it("allows active members to request group history and rejects revoked members", () => {
    expect(hasActiveMembership(active, "member-a")).toBe(true);
    expect(hasActiveMembership(revoked, "member-a")).toBe(false);
    expect(hasRevokedMembership(revoked, "member-a")).toBe(true);
    expect(hasRevokedMembership(active, "member-a")).toBe(false);
  });

  it("allows an active recipient to fetch only their own epoch wrap", () => {
    expect(canFetchOwnEpochWrap(active, "member-a", "member-a")).toBe(true);
    expect(canFetchOwnEpochWrap(active, "member-a", "member-b")).toBe(false);
    expect(canFetchOwnEpochWrap(revoked, "member-a", "member-a")).toBe(false);
  });

  it("requires exactly one wrap for every remaining active member", () => {
    const wraps = [
      { userId: "owner", publicKeyId: "owner-key", wrappedKey: "wrapped-owner" },
      { userId: "member-b", publicKeyId: "member-key", wrappedKey: "wrapped-member" }
    ];
    expect(hasCompleteActiveMemberWraps(["owner", "member-b"], wraps)).toBe(true);
    expect(hasCompleteActiveMemberWraps(["owner", "member-b"], [wraps[0]])).toBe(false);
    expect(hasCompleteActiveMemberWraps(["owner"], [wraps[0], wraps[0]])).toBe(false);
    expect(hasCompleteActiveMemberWraps(["owner"], [wraps[1]])).toBe(false);
  });

  it("does not include a revoked member in the next epoch's recipient set", () => {
    expect(hasCompleteActiveMemberWraps(
      ["owner", "member-b"],
      [
        { userId: "owner", publicKeyId: "owner-key", wrappedKey: "new-owner-wrap" },
        { userId: "member-b", publicKeyId: "member-key", wrappedKey: "new-member-wrap" }
      ]
    )).toBe(true);
    expect(hasCompleteActiveMemberWraps(
      ["owner", "member-b"],
      [
        { userId: "owner", publicKeyId: "owner-key", wrappedKey: "new-owner-wrap" },
        { userId: "member-b", publicKeyId: "member-key", wrappedKey: "new-member-wrap" },
        { userId: "revoked", publicKeyId: "revoked-key", wrappedKey: "must-not-be-wrapped" }
      ]
    )).toBe(false);
  });
});
