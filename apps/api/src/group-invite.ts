import crypto from "node:crypto";

export function createJoinCode(): string {
  return crypto.randomBytes(12).toString("base64url");
}

export function hashJoinCode(joinCode: string): string {
  return crypto.createHash("sha256").update(joinCode).digest("hex");
}
