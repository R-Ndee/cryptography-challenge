export type GroupMembership = { userId: string; removedAt: Date | null } | null;
export type RotationWrap = { userId: string; publicKeyId: string; wrappedKey: string };

export function hasActiveMembership(membership: GroupMembership, userId: string): boolean {
  return membership !== null && membership.userId === userId && membership.removedAt === null;
}

export function hasRevokedMembership(membership: GroupMembership, userId: string): boolean {
  return membership !== null && membership.userId === userId && membership.removedAt !== null;
}

export function hasCompleteActiveMemberWraps(activeMemberIds: readonly string[], wraps: readonly RotationWrap[]): boolean {
  if (new Set(wraps.map((wrap) => wrap.userId)).size !== wraps.length) return false;
  if (new Set(activeMemberIds).size !== activeMemberIds.length) return false;
  return activeMemberIds.length === wraps.length && activeMemberIds.every((userId) => wraps.some((wrap) => wrap.userId === userId));
}

export function canFetchOwnEpochWrap(membership: GroupMembership, userId: string, wrapUserId: string | null): boolean {
  return hasActiveMembership(membership, userId) && wrapUserId === userId;
}
