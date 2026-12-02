import jwt from "jsonwebtoken";
import crypto from "node:crypto";
import type { Request, Response, NextFunction } from "express";

export type AuthUser = { id: string; email: string };

export function accessToken(user: AuthUser): string {
  const secret = process.env.JWT_ACCESS_SECRET;
  if (!secret) throw new Error("JWT_ACCESS_SECRET is not configured");
  return jwt.sign({ sub: user.id, email: user.email }, secret, { expiresIn: "5m" });
}

export function refreshToken(): string {
  return crypto.randomBytes(32).toString("base64url");
}

export function hashRefreshToken(token: string): string {
  const pepper = process.env.REFRESH_TOKEN_PEPPER;
  if (!pepper) throw new Error("REFRESH_TOKEN_PEPPER is not configured");
  return crypto.createHash("sha256").update(token + pepper).digest("hex");
}

export function authenticate(req: Request, res: Response, next: NextFunction): void {
  const header = req.headers.authorization;
  if (!header?.startsWith("Bearer ")) {
    res.status(401).json({ code: "UNAUTHORIZED", message: "Authentication required", requestId: req.headers["x-request-id"] ?? crypto.randomUUID() });
    return;
  }
  try {
    const secret = process.env.JWT_ACCESS_SECRET;
    if (!secret) throw new Error("JWT_ACCESS_SECRET is not configured");
    const payload = jwt.verify(header.slice(7), secret) as jwt.JwtPayload;
    (req as Request & { auth?: AuthUser }).auth = { id: String(payload.sub), email: String(payload.email) };
    next();
  } catch {
    res.status(401).json({ code: "UNAUTHORIZED", message: "Invalid or expired access token", requestId: crypto.randomUUID() });
  }
}
