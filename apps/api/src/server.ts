import "./env.js";
import express from "express";
import cors from "cors";
import helmet from "helmet";
import cookieParser from "cookie-parser";
import { createServer } from "node:http";
import crypto from "node:crypto";
import argon2 from "argon2";
import { Prisma, PrismaClient } from "@prisma/client";
import { Server } from "socket.io";
import { z } from "zod";
import jwt from "jsonwebtoken";
import { ApiError } from "./errors.js";
import { authenticate, accessToken, refreshToken, hashRefreshToken, type AuthUser } from "./auth.js";
import { createJoinCode, hashJoinCode } from "./group-invite.js";
import { canFetchOwnEpochWrap, hasActiveMembership, hasCompleteActiveMemberWraps, hasRevokedMembership } from "./group-access.js";

const app = express();
const prisma = new PrismaClient();
const httpServer = createServer(app);
const io = new Server(httpServer, { cors: { origin: process.env.WEB_ORIGIN ?? "http://localhost:5173", credentials: true } });

const accessSecret = process.env.JWT_ACCESS_SECRET;
const refreshPepper = process.env.REFRESH_TOKEN_PEPPER;
if (!accessSecret || !refreshPepper) {
  throw new Error("JWT_ACCESS_SECRET and REFRESH_TOKEN_PEPPER must be configured");
}

app.use(helmet({
  crossOriginResourcePolicy: { policy: "cross-origin" },
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'"],
      styleSrc: ["'self'"],
      connectSrc: ["'self'", "ws:", "wss:"],
      objectSrc: ["'none'"],
      frameAncestors: ["'none'"],
      baseUri: ["'self'"]
    }
  }
}));
app.use(cors({ origin: process.env.WEB_ORIGIN ?? "http://localhost:5173", credentials: true }));
app.use(express.json({ limit: "1mb" }));
app.use(cookieParser());

const mutatingMethods = new Set(["POST", "PUT", "PATCH", "DELETE"]);
app.use((req, res, next) => {
  if (!mutatingMethods.has(req.method)) return next();
  const origin = req.headers.origin;
  const allowed = process.env.WEB_ORIGIN ?? "http://localhost:5173";
  if (origin && origin !== allowed) {
    res.status(403).json({ code: "FORBIDDEN", message: "Origin is not allowed", requestId: crypto.randomUUID() });
    return;
  }
  next();
});

function createRateLimit(options: { name: string; limit: number; windowMs: number }) {
  const windows = new Map<string, { count: number; resetAt: number }>();
  return (req: express.Request, res: express.Response, next: express.NextFunction) => {
    const actor = req.headers.authorization?.slice(7) ?? req.ip;
    const key = `${options.name}:${actor}:${req.path}`;
    const now = Date.now();
    const state = windows.get(key);
    if (!state || state.resetAt <= now) {
      windows.set(key, { count: 1, resetAt: now + options.windowMs });
      return next();
    }
    if (state.count >= options.limit) {
      res.setHeader("Retry-After", String(Math.ceil((state.resetAt - now) / 1000)));
      res.status(429).json({ code: "RATE_LIMITED", message: "Too many requests", requestId: crypto.randomUUID() });
      return;
    }
    state.count += 1;
    next();
  };
}

app.use("/api/v1/auth/register", createRateLimit({ name: "register", limit: 5, windowMs: 60 * 60 * 1000 }));
app.use("/api/v1/groups/join", createRateLimit({ name: "join", limit: 20, windowMs: 60 * 60 * 1000 }));
app.use("/api/v1/groups/:groupId/messages", createRateLimit({ name: "group-message", limit: 60, windowMs: 60 * 1000 }));
app.use("/api/v1/private/conversations/:conversationId/messages", createRateLimit({ name: "private-message", limit: 60, windowMs: 60 * 1000 }));
app.use("/api/v1/users/me/key-backup", createRateLimit({ name: "key-backup", limit: 10, windowMs: 60 * 60 * 1000 }));

const requestWindows = new Map<string, { count: number; resetAt: number }>();
app.use("/api/v1/auth/login", (req, res, next) => {
  const key = `login:${req.ip}:${String(req.body?.login ?? "")}`;
  const now = Date.now();
  const state = requestWindows.get(key);
  if (!state || state.resetAt <= now) {
    requestWindows.set(key, { count: 1, resetAt: now + 15 * 60 * 1000 });
    return next();
  }
  if (state.count >= 5) {
    res.setHeader("Retry-After", String(Math.ceil((state.resetAt - now) / 1000)));
    res.status(429).json({ code: "RATE_LIMITED", message: "Too many login attempts", requestId: crypto.randomUUID() });
    return;
  }
  state.count += 1;
  next();
});

type AuthedRequest = express.Request & { auth?: AuthUser };

function envelope(res: express.Response, data: unknown, status = 200): void {
  res.status(status).json({ data, requestId: crypto.randomUUID() });
}

function errorHandler(error: unknown, req: express.Request, res: express.Response, _next: express.NextFunction): void {
  if (error instanceof ApiError) {
    res.status(error.status).json({ code: error.code, message: error.message, details: error.details, requestId: crypto.randomUUID() });
    return;
  }
  if (error instanceof z.ZodError) {
    res.status(400).json({ code: "VALIDATION_ERROR", message: "Request validation failed", details: error.flatten(), requestId: crypto.randomUUID() });
    return;
  }
  console.error("INTERNAL_ERROR", crypto.randomUUID(), req.method, req.path);
  res.status(500).json({ code: "INTERNAL_ERROR", message: "Unexpected server error", requestId: crypto.randomUUID() });
}

app.get("/api/v1/health", (_req, res) => envelope(res, { ok: true }));

const registerSchema = z.object({
  email: z.string().email().max(254),
  username: z.string().regex(/^[a-zA-Z0-9_.]{3,32}$/),
  password: z.string().min(12).max(128),
  displayName: z.string().min(1).max(64),
  publicKey: z.object({
    id: z.string().uuid().optional(),
    algorithm: z.literal("RSA-OAEP-3072-SHA256"),
    spkiBase64Url: z.string().min(100),
    usages: z.array(z.literal("unwrapKey"))
  }),
  keyBackup: z.object({
    encryptedPkcs8: z.string().min(1),
    salt: z.string().length(24),
    iv: z.string().length(16),
    iterations: z.number().int().min(600000),
    cipherVersion: z.literal("AES-GCM-PBKDF2-SHA256-v1")
  })
});

app.post("/api/v1/auth/register", async (req, res, next) => {
  try {
    const body = registerSchema.parse(req.body);
    const existing = await prisma.user.findFirst({ where: { OR: [{ email: body.email.toLowerCase() }, { username: body.username }] } });
    if (existing) throw new ApiError(409, "CONFLICT", "Email or username already exists");
    const passwordHash = await argon2.hash(body.password);
    const user = await prisma.$transaction(async (tx) => {
      const created = await tx.user.create({ data: { email: body.email.toLowerCase(), username: body.username, passwordHash, displayName: body.displayName } });
      const publicKey = await tx.userPublicKey.create({ data: {
        userId: created.id,
        spkiBase64Url: body.publicKey.spkiBase64Url,
        fingerprintSha256: crypto.createHash("sha256").update(Buffer.from(body.publicKey.spkiBase64Url, "base64url")).digest("hex"),
        algorithm: body.publicKey.algorithm
      } });
      await tx.keyBackup.create({ data: {
        userId: created.id,
        publicKeyId: publicKey.id,
        encryptedPkcs8: body.keyBackup.encryptedPkcs8,
        salt: body.keyBackup.salt,
        iv: body.keyBackup.iv,
        iterations: body.keyBackup.iterations,
        cipherVersion: body.keyBackup.cipherVersion
      } });
      return created;
    });
    envelope(res, { id: user.id, email: user.email, username: user.username, displayName: user.displayName }, 201);
  } catch (error) { next(error); }
});

app.post("/api/v1/auth/login", async (req, res, next) => {
  try {
    const body = z.object({ login: z.string().min(3).max(254), password: z.string().min(12).max(128) }).parse(req.body);
    const user = await prisma.user.findFirst({ where: { OR: [{ email: body.login.toLowerCase() }, { username: body.login }] } });
    if (!user || !(await argon2.verify(user.passwordHash, body.password))) throw new ApiError(401, "UNAUTHORIZED", "Invalid credentials");
    const token = refreshToken();
    await prisma.refreshSession.create({ data: { userId: user.id, tokenHash: hashRefreshToken(token), expiresAt: new Date(Date.now() + 30 * 24 * 60 * 60 * 1000) } });
    res.cookie("refresh_token", token, { httpOnly: true, secure: process.env.COOKIE_SECURE === "true", sameSite: "strict", maxAge: 30 * 24 * 60 * 60 * 1000 });
    envelope(res, { accessToken: accessToken({ id: user.id, email: user.email }), user: { id: user.id, username: user.username, displayName: user.displayName } });
  } catch (error) { next(error); }
});

app.post("/api/v1/auth/refresh", async (req, res, next) => {
  try {
    const token = req.cookies?.refresh_token as string | undefined;
    if (!token) throw new ApiError(401, "UNAUTHORIZED", "Refresh session required");
    const session = await prisma.refreshSession.findFirst({ where: { tokenHash: hashRefreshToken(token), revokedAt: null, expiresAt: { gt: new Date() } }, include: { user: true } });
    if (!session) throw new ApiError(401, "UNAUTHORIZED", "Invalid refresh session");
    await prisma.refreshSession.update({ where: { id: session.id }, data: { revokedAt: new Date() } });
    const nextToken = refreshToken();
    await prisma.refreshSession.create({ data: { userId: session.userId, tokenHash: hashRefreshToken(nextToken), expiresAt: new Date(Date.now() + 30 * 24 * 60 * 60 * 1000) } });
    res.cookie("refresh_token", nextToken, { httpOnly: true, secure: process.env.COOKIE_SECURE === "true", sameSite: "strict", maxAge: 30 * 24 * 60 * 60 * 1000 });
    envelope(res, { accessToken: accessToken({ id: session.user.id, email: session.user.email }) });
  } catch (error) { next(error); }
});

app.post("/api/v1/auth/logout", authenticate, async (req, res, next) => {
  try {
    const token = req.cookies?.refresh_token as string | undefined;
    if (token) await prisma.refreshSession.updateMany({ where: { tokenHash: hashRefreshToken(token) }, data: { revokedAt: new Date() } });
    res.clearCookie("refresh_token");
    res.status(204).end();
  } catch (error) { next(error); }
});

app.get("/api/v1/users/me", authenticate, async (req: AuthedRequest, res, next) => {
  try {
    const user = await prisma.user.findUnique({ where: { id: req.auth!.id }, include: { publicKeys: { where: { active: true }, take: 1 } } });
    if (!user) throw new ApiError(404, "NOT_FOUND", "User not found");
    envelope(res, { id: user.id, email: user.email, username: user.username, displayName: user.displayName, publicKey: user.publicKeys[0] ?? null });
  } catch (error) { next(error); }
});

app.get("/api/v1/users/:id/public-key", authenticate, async (req, res, next) => {
  try {
    const id = String(req.params.id);
    const key = await prisma.userPublicKey.findFirst({ where: { userId: id, active: true } });
    if (!key) throw new ApiError(404, "NOT_FOUND", "Public key not found");
    envelope(res, { id: key.id, spkiBase64Url: key.spkiBase64Url, fingerprintSha256: key.fingerprintSha256, algorithm: key.algorithm, active: key.active });
  } catch (error) { next(error); }
});

app.patch("/api/v1/users/me", authenticate, async (req: AuthedRequest, res, next) => {
  try {
    const body = z.object({ displayName: z.string().min(1).max(64).optional(), username: z.string().regex(/^[a-zA-Z0-9_.]{3,32}$/).optional() }).parse(req.body);
    const user = await prisma.user.update({ where: { id: req.auth!.id }, data: body });
    envelope(res, { id: user.id, username: user.username, displayName: user.displayName });
  } catch (error) { next(error); }
});

app.get("/api/v1/users/me/key-backup", authenticate, async (req: AuthedRequest, res, next) => {
  try {
    const backup = await prisma.keyBackup.findFirst({ where: { userId: req.auth!.id }, orderBy: { createdAt: "desc" } });
    if (!backup) throw new ApiError(404, "NOT_FOUND", "Key backup not found");
    envelope(res, { encryptedPkcs8: backup.encryptedPkcs8, salt: backup.salt, iv: backup.iv, iterations: backup.iterations, cipherVersion: backup.cipherVersion });
  } catch (error) { next(error); }
});

app.get("/api/v1/groups", authenticate, async (req: AuthedRequest, res, next) => {
  try {
    const memberships = await prisma.groupMember.findMany({
      where: { userId: req.auth!.id, removedAt: null },
      include: { group: { include: { messages: { where: { deletedAt: null }, orderBy: [{ createdAt: "desc" }, { id: "desc" }], take: 1, select: { isEncrypted: true, content: true, createdAt: true } } } } }
    });
    envelope(res, memberships.map((m) => {
      const lastMessage = m.group.messages[0];
      return {
        id: m.group.id,
        name: m.group.name,
        description: m.group.description,
        role: m.role,
        lastMessage: lastMessage ? (lastMessage.isEncrypted ? "Encrypted message" : lastMessage.content) : null,
        lastMessageAt: lastMessage?.createdAt.toISOString() ?? null
      };
    }));
  } catch (error) { next(error); }
});

app.get("/api/v1/groups/:groupId", authenticate, async (req: AuthedRequest, res, next) => {
  try {
    const groupId = String(req.params.groupId);
    await requireGroupMember(groupId, req.auth!.id);
    const group = await prisma.group.findUnique({ where: { id: groupId } });
    if (!group) throw new ApiError(404, "NOT_FOUND", "Group not found");
    const epoch = await prisma.groupEpoch.findFirst({ where: { groupId, status: "active" }, orderBy: { generation: "desc" } });
    envelope(res, {
      id: group.id,
      name: group.name,
      description: group.description,
      ownerId: group.ownerId,
      activeEpochId: epoch?.id ?? null,
      activeEpochGeneration: epoch?.generation ?? null,
      lastRotatedAt: epoch && epoch.generation > 1 ? epoch.createdAt.toISOString() : null
    });
  } catch (error) { next(error); }
});

app.get("/api/v1/groups/:groupId/members", authenticate, async (req: AuthedRequest, res, next) => {
  try {
    const groupId = String(req.params.groupId);
    await requireGroupMember(groupId, req.auth!.id);
    const requester = await prisma.groupMember.findUnique({ where: { groupId_userId: { groupId, userId: req.auth!.id } } });
    const members = await prisma.groupMember.findMany({
      where: { groupId, ...(requester?.role === "owner" ? {} : { removedAt: null }) },
      include: { user: { select: { id: true, username: true, displayName: true } } },
      orderBy: [{ removedAt: "asc" }, { joinedAt: "asc" }]
    });
    envelope(res, members.map((member) => ({
      id: member.user.id,
      username: member.user.username,
      displayName: member.user.displayName,
      role: member.role,
      status: member.removedAt ? "revoked" : "active",
      removedAt: member.removedAt?.toISOString() ?? null
    })));
  } catch (error) { next(error); }
});

app.get("/api/v1/groups/:groupId/epochs/:epochId/key-wrap", authenticate, async (req: AuthedRequest, res, next) => {
  try {
    const groupId = String(req.params.groupId);
    const epochId = String(req.params.epochId);
    const wrap = await prisma.$transaction(async (tx) => {
      const member = await tx.groupMember.findUnique({ where: { groupId_userId: { groupId, userId: req.auth!.id } } });
      if (!hasActiveMembership(member, req.auth!.id)) throw new ApiError(403, "FORBIDDEN", "Active group membership required");
      const epoch = await tx.groupEpoch.findFirst({ where: { id: epochId, groupId } });
      if (!epoch) throw new ApiError(404, "NOT_FOUND", "Group epoch not found");
      const ownWrap = await tx.groupKeyWrap.findFirst({ where: { epochId, userId: req.auth!.id } });
      if (!ownWrap || !canFetchOwnEpochWrap(member, req.auth!.id, ownWrap.userId)) {
        throw new ApiError(422, "KEY_NOT_AVAILABLE", "No wrapped key exists for this account and epoch. Ask a group owner to share the key.");
      }
      return ownWrap;
    }, { isolationLevel: Prisma.TransactionIsolationLevel.Serializable });
    envelope(res, { epochId: wrap.epochId, publicKeyId: wrap.publicKeyId, wrappedKey: wrap.wrappedKey, wrapAlgorithm: wrap.wrapAlgorithm, cipherVersion: "AES-GCM-v1" });
  } catch (error) { next(error); }
});

app.post("/api/v1/groups/:groupId/key-wraps", authenticate, async (req: AuthedRequest, res, next) => {
  try {
    const groupId = String(req.params.groupId);
    const body = z.object({
      epochId: z.string().uuid(),
      userId: z.string().uuid(),
      publicKeyId: z.string().uuid(),
      wrappedKey: z.string().min(1)
    }).parse(req.body);
    const epoch = await prisma.$transaction(async (tx) => {
      const owner = await tx.groupMember.findUnique({ where: { groupId_userId: { groupId, userId: req.auth!.id } } });
      if (!owner || owner.role !== "owner" || owner.removedAt) throw new ApiError(403, "FORBIDDEN", "Group owner required");
      const member = await tx.groupMember.findUnique({ where: { groupId_userId: { groupId, userId: body.userId } } });
      if (!hasActiveMembership(member, body.userId)) throw new ApiError(422, "VALIDATION_ERROR", "Recipient is not an active group member");
      const publicKey = await tx.userPublicKey.findFirst({ where: { id: body.publicKeyId, userId: body.userId, active: true } });
      if (!publicKey) throw new ApiError(422, "VALIDATION_ERROR", "Recipient public key is invalid");
      const activeEpoch = await tx.groupEpoch.findUnique({ where: { id: body.epochId } });
      if (!activeEpoch || activeEpoch.groupId !== groupId || activeEpoch.status !== "active") throw new ApiError(422, "KEY_NOT_AVAILABLE", "Epoch is not active");
      await tx.groupKeyWrap.upsert({
        where: { epochId_userId_publicKeyId: { epochId: activeEpoch.id, userId: body.userId, publicKeyId: body.publicKeyId } },
        update: { wrappedKey: body.wrappedKey },
        create: { epochId: activeEpoch.id, userId: body.userId, publicKeyId: body.publicKeyId, wrappedKey: body.wrappedKey, wrapAlgorithm: "RSA-OAEP-3072-SHA256" }
      });
      return activeEpoch;
    }, { isolationLevel: Prisma.TransactionIsolationLevel.Serializable });
    io.to(`user:${body.userId}`).emit("chat:key_wrap_available", { groupId, epochId: epoch.id });
    envelope(res, { epochId: epoch.id, userId: body.userId });
  } catch (error) { next(error); }
});

app.post("/api/v1/groups", authenticate, async (req: AuthedRequest, res, next) => {
  try {
    const body = z.object({ name: z.string().min(1).max(80), description: z.string().max(240).optional() }).parse(req.body);
    const keyWraps = z.array(z.object({ publicKeyId: z.string().uuid(), wrappedKey: z.string().min(1) })).length(1).parse((req.body as { keyWraps?: unknown }).keyWraps);
    const ownerPublicKey = await prisma.userPublicKey.findFirst({ where: { id: keyWraps[0].publicKeyId, userId: req.auth!.id, active: true } });
    if (!ownerPublicKey) throw new ApiError(422, "VALIDATION_ERROR", "Owner public key is invalid");
    const joinCode = createJoinCode();
    const group = await prisma.$transaction(async (tx) => {
      const created = await tx.group.create({ data: { name: body.name, description: body.description, ownerId: req.auth!.id, joinCodeHash: hashJoinCode(joinCode) } });
      await tx.groupMember.create({ data: { groupId: created.id, userId: req.auth!.id, role: "owner" } });
      const epoch = await tx.groupEpoch.create({ data: { groupId: created.id, generation: 1, createdBy: req.auth!.id } });
      await tx.groupKeyWrap.createMany({ data: keyWraps.map((wrap) => ({ epochId: epoch.id, userId: req.auth!.id, publicKeyId: wrap.publicKeyId, wrappedKey: wrap.wrappedKey, wrapAlgorithm: "RSA-OAEP-3072-SHA256" })) });
      return { created, epoch };
    });
    envelope(res, { id: group.created.id, name: group.created.name, joinCode, ownerId: req.auth!.id, activeEpochId: group.epoch.id }, 201);
  } catch (error) { next(error); }
});

app.post("/api/v1/groups/:groupId/invite-code/regenerate", authenticate, async (req: AuthedRequest, res, next) => {
  try {
    const groupId = String(req.params.groupId);
    const owner = await prisma.groupMember.findUnique({ where: { groupId_userId: { groupId, userId: req.auth!.id } } });
    if (!owner || owner.role !== "owner" || owner.removedAt) throw new ApiError(403, "FORBIDDEN", "Group owner required");
    const joinCode = createJoinCode();
    await prisma.group.update({
      where: { id: groupId },
      data: { joinCodeHash: hashJoinCode(joinCode) }
    });
    envelope(res, { joinCode });
  } catch (error) { next(error); }
});

app.post("/api/v1/groups/join", authenticate, async (req: AuthedRequest, res, next) => {
  try {
    const body = z.object({ joinCode: z.string().min(8).max(128) }).parse(req.body);
    const hash = hashJoinCode(body.joinCode);
    const { group, epoch } = await prisma.$transaction(async (tx) => {
      const group = await tx.group.findUnique({ where: { joinCodeHash: hash } });
      if (!group) throw new ApiError(404, "NOT_FOUND", "Group not found");
      const membership = await tx.groupMember.findUnique({ where: { groupId_userId: { groupId: group.id, userId: req.auth!.id } } });
      if (hasRevokedMembership(membership, req.auth!.id)) {
        throw new ApiError(403, "FORBIDDEN", "Access to this group was revoked");
      }
      await tx.groupMember.upsert({
        where: { groupId_userId: { groupId: group.id, userId: req.auth!.id } },
        update: {},
        create: { groupId: group.id, userId: req.auth!.id, role: "member" }
      });
      const epoch = await tx.groupEpoch.findFirst({
        where: { groupId: group.id, status: "active" },
        orderBy: { generation: "desc" }
      });
      return { group, epoch };
    }, { isolationLevel: Prisma.TransactionIsolationLevel.Serializable });
    envelope(res, {
      id: group.id,
      name: group.name,
      activeEpochId: epoch ? epoch.id : null
    });
  } catch (error) { next(error); }
});

async function requireGroupMember(groupId: string, userId: string): Promise<void> {
  const member = await prisma.groupMember.findUnique({ where: { groupId_userId: { groupId, userId } } });
  if (!hasActiveMembership(member, userId)) throw new ApiError(403, "FORBIDDEN", "Active group membership required");
}

app.get("/api/v1/groups/:groupId/messages", authenticate, async (req: AuthedRequest, res, next) => {
  try {
    const groupId = String(req.params.groupId);
    const limit = Math.min(Number(req.query.limit ?? 50), 50);
    const messages = await prisma.$transaction(async (tx) => {
      const member = await tx.groupMember.findUnique({ where: { groupId_userId: { groupId, userId: req.auth!.id } } });
      if (!hasActiveMembership(member, req.auth!.id)) throw new ApiError(403, "FORBIDDEN", "Active group membership required");
      return tx.groupMessage.findMany({ where: { groupId, deletedAt: null }, take: limit, orderBy: [{ createdAt: "desc" }, { id: "desc" }] });
    }, { isolationLevel: Prisma.TransactionIsolationLevel.Serializable });
    envelope(res, { items: messages.map((m) => ({ id: m.id, senderId: m.senderId, epochId: m.epochId, isEncrypted: m.isEncrypted, content: m.content, ciphertext: m.ciphertext, iv: m.iv, aadHash: m.aadHash, cipherVersion: m.cipherVersion, plaintextSize: m.plaintextSize, createdBucket: m.createdBucket, createdAt: m.createdAt.toISOString() })), nextCursor: null });
  } catch (error) { next(error); }
});

app.post("/api/v1/groups/:groupId/messages", authenticate, async (req: AuthedRequest, res, next) => {
  try {
    const groupId = String(req.params.groupId);
    const body = z.discriminatedUnion("isEncrypted", [
      z.object({
        isEncrypted: z.literal(true), id: z.string().uuid(), epochId: z.string().uuid(),
        ciphertext: z.string().min(1).max(94600), iv: z.string().length(16),
        aadHash: z.string().length(64), createdBucket: z.number().int().min(0),
        cipherVersion: z.literal("AES-GCM-v1"), plaintextSize: z.number().int().min(1).max(51200)
      }),
      z.object({
        isEncrypted: z.literal(false), id: z.string().uuid(),
        content: z.string().min(1), createdBucket: z.number().int().min(0)
      })
    ]).parse(req.body);
    const plaintextSize = body.isEncrypted ? body.plaintextSize : Buffer.byteLength(body.content, "utf8");
    if (plaintextSize > 51200) throw new ApiError(422, "VALIDATION_ERROR", "Message exceeds the 50 KB limit");
    if (body.isEncrypted) {
      const canonicalAad = [
        "CRYPTEX/AES-GCM/v1",
        `groupId=${groupId}`,
        `epochId=${body.epochId}`,
        `senderId=${req.auth!.id}`,
        `messageId=${body.id}`,
        `createdBucket=${body.createdBucket}`
      ].join("\n");
      const expectedAadHash = crypto.createHash("sha256").update(canonicalAad, "utf8").digest("hex");
      if (body.aadHash !== expectedAadHash) throw new ApiError(422, "VALIDATION_ERROR", "AAD hash does not match canonical message context");
    }
    const { message, created } = await prisma.$transaction(async (tx) => {
      const member = await tx.groupMember.findUnique({ where: { groupId_userId: { groupId, userId: req.auth!.id } } });
      if (!hasActiveMembership(member, req.auth!.id)) throw new ApiError(403, "FORBIDDEN", "Active group membership required");
      const epoch = body.isEncrypted
        ? await tx.groupEpoch.findFirst({ where: { id: body.epochId, groupId, status: "active" } })
        : await tx.groupEpoch.findFirst({ where: { groupId, status: "active" }, orderBy: { generation: "desc" } });
      if (!epoch) throw new ApiError(422, "KEY_NOT_AVAILABLE", "Group epoch is not active");
      const existing = await tx.groupMessage.findUnique({ where: { id: body.id } });
      if (existing) {
        const samePayload = body.isEncrypted
          ? existing.isEncrypted && existing.ciphertext === body.ciphertext && existing.iv === body.iv
          : !existing.isEncrypted && existing.content === body.content;
        if (!samePayload) throw new ApiError(409, "CONFLICT", "Message ID conflicts with existing payload");
        return { message: existing, created: false };
      }
      const createdMessage = await tx.groupMessage.create({ data: body.isEncrypted
        ? { id: body.id, groupId, epochId: body.epochId, senderId: req.auth!.id, isEncrypted: true, ciphertext: body.ciphertext, iv: body.iv, aadHash: body.aadHash, cipherVersion: body.cipherVersion, plaintextSize: body.plaintextSize, createdBucket: body.createdBucket }
        : { id: body.id, groupId, epochId: epoch.id, senderId: req.auth!.id, isEncrypted: false, content: body.content, ciphertext: null, iv: null, aadHash: null, cipherVersion: null, plaintextSize, createdBucket: body.createdBucket }
      });
      return { message: createdMessage, created: true };
    }, { isolationLevel: Prisma.TransactionIsolationLevel.Serializable });
    if (!created) {
      envelope(res, { id: message.id });
      return;
    }
    io.to(`group:${groupId}`).emit("chat:group_message", { id: message.id, senderId: message.senderId, epochId: message.epochId, isEncrypted: message.isEncrypted, content: message.content, ciphertext: message.ciphertext, iv: message.iv, cipherVersion: message.cipherVersion, createdAt: message.createdAt.toISOString() });
    envelope(res, { id: message.id }, 201);
  } catch (error) { next(error); }
});

type GroupWrapInput = { userId: string; publicKeyId: string; wrappedKey: string };

async function validateActiveMemberWraps(tx: Prisma.TransactionClient, groupId: string, keyWraps: GroupWrapInput[], excludingUserId?: string): Promise<void> {
  const activeMembers = await tx.groupMember.findMany({
    where: { groupId, removedAt: null, ...(excludingUserId ? { userId: { not: excludingUserId } } : {}) },
    select: { userId: true }
  });
  const memberIds = new Set(activeMembers.map((member) => member.userId));
  if (!hasCompleteActiveMemberWraps([...memberIds], keyWraps)) {
    throw new ApiError(422, "VALIDATION_ERROR", "Every active group member must receive exactly one key wrap");
  }
  const validKeys = await tx.userPublicKey.findMany({
    where: {
      id: { in: keyWraps.map((wrap) => wrap.publicKeyId) },
      userId: { in: [...memberIds] },
      active: true
    },
    select: { id: true, userId: true }
  });
  const keyOwners = new Map(validKeys.map((key) => [key.id, key.userId]));
  if (keyWraps.some((wrap) => keyOwners.get(wrap.publicKeyId) !== wrap.userId)) {
    throw new ApiError(422, "VALIDATION_ERROR", "Key wrap public key does not belong to its recipient");
  }
}

app.delete("/api/v1/groups/:groupId/members/:userId", authenticate, async (req: AuthedRequest, res, next) => {
  try {
    const groupId = String(req.params.groupId);
    const removedUserId = String(req.params.userId);
    const body = z.object({
      keyWraps: z.array(z.object({
        userId: z.string().uuid(),
        publicKeyId: z.string().uuid(),
        wrappedKey: z.string().min(1)
      })).min(1)
    }).parse(req.body ?? {});
    const owner = await prisma.groupMember.findUnique({ where: { groupId_userId: { groupId, userId: req.auth!.id } } });
    if (!owner || owner.role !== "owner" || owner.removedAt) throw new ApiError(403, "FORBIDDEN", "Group owner required");
    if (removedUserId === req.auth!.id) throw new ApiError(400, "VALIDATION_ERROR", "Owner cannot remove themselves");
    let nextEpochId = "";
    await prisma.$transaction(async (tx) => {
      const currentOwner = await tx.groupMember.findUnique({ where: { groupId_userId: { groupId, userId: req.auth!.id } } });
      if (!currentOwner || currentOwner.role !== "owner" || currentOwner.removedAt) throw new ApiError(403, "FORBIDDEN", "Group owner required");
      const target = await tx.groupMember.findUnique({ where: { groupId_userId: { groupId, userId: removedUserId } } });
      if (!target || target.removedAt) throw new ApiError(404, "NOT_FOUND", "Active group member not found");
      await validateActiveMemberWraps(tx, groupId, body.keyWraps, removedUserId);
      await tx.groupMember.update({ where: { groupId_userId: { groupId, userId: removedUserId } }, data: { removedAt: new Date() } });
      await tx.groupEpoch.updateMany({ where: { groupId, status: "active" }, data: { status: "retired" } });
      const old = await tx.groupEpoch.findFirst({ where: { groupId }, orderBy: { generation: "desc" } });
      const nextEpoch = await tx.groupEpoch.create({ data: { groupId, generation: (old?.generation ?? 0) + 1, createdBy: req.auth!.id } });
      await tx.groupKeyWrap.createMany({ data: body.keyWraps.map((keyWrap) => ({
        epochId: nextEpoch.id,
        userId: keyWrap.userId,
        publicKeyId: keyWrap.publicKeyId,
        wrappedKey: keyWrap.wrappedKey,
        wrapAlgorithm: "RSA-OAEP-3072-SHA256"
      })) });
      nextEpochId = nextEpoch.id;
    }, { isolationLevel: Prisma.TransactionIsolationLevel.Serializable });
    const room = `group:${groupId}`;
    io.to(room).emit("chat:membership_removed", { groupId, removedUserId, activeEpochId: nextEpochId });
    const sockets = await io.in(room).fetchSockets();
    for (const socket of sockets) {
      if (socket.data.userId === removedUserId) await socket.leave(room);
    }
    io.to(room).emit("chat:epoch_rotated", { groupId, epochId: nextEpochId });
    envelope(res, { groupId, removedUserId, activeEpochId: nextEpochId });
  } catch (error) { next(error); }
});

app.post("/api/v1/groups/:groupId/rotate", authenticate, async (req: AuthedRequest, res, next) => {
  try {
    const groupId = String(req.params.groupId);
    const body = z.object({
      keyWraps: z.array(z.object({
        userId: z.string().uuid(),
        publicKeyId: z.string().uuid(),
        wrappedKey: z.string().min(1)
      })).min(1)
    }).parse(req.body);
    const owner = await prisma.groupMember.findUnique({ where: { groupId_userId: { groupId, userId: req.auth!.id } } });
    if (!owner || owner.role !== "owner" || owner.removedAt) throw new ApiError(403, "FORBIDDEN", "Group owner required");
    const epoch = await prisma.$transaction(async (tx) => {
      const currentOwner = await tx.groupMember.findUnique({ where: { groupId_userId: { groupId, userId: req.auth!.id } } });
      if (!currentOwner || currentOwner.role !== "owner" || currentOwner.removedAt) throw new ApiError(403, "FORBIDDEN", "Group owner required");
      await validateActiveMemberWraps(tx, groupId, body.keyWraps);
      await tx.groupEpoch.updateMany({ where: { groupId, status: "active" }, data: { status: "retired" } });
      const old = await tx.groupEpoch.findFirst({ where: { groupId }, orderBy: { generation: "desc" } });
      const nextEpoch = await tx.groupEpoch.create({ data: { groupId, generation: (old?.generation ?? 0) + 1, createdBy: req.auth!.id } });
      await tx.groupKeyWrap.createMany({ data: body.keyWraps.map((wrap) => ({
        epochId: nextEpoch.id,
        userId: wrap.userId,
        publicKeyId: wrap.publicKeyId,
        wrappedKey: wrap.wrappedKey,
        wrapAlgorithm: "RSA-OAEP-3072-SHA256"
      })) });
      return nextEpoch;
    }, { isolationLevel: Prisma.TransactionIsolationLevel.Serializable });
    io.to(`group:${groupId}`).emit("chat:epoch_rotated", { groupId, epochId: epoch.id });
    envelope(res, { epochId: epoch.id, generation: epoch.generation }, 201);
  } catch (error) { next(error); }
});

app.post("/api/v1/private/conversations", authenticate, async (req: AuthedRequest, res, next) => {
  try {
    const body = z.object({ participantId: z.string().uuid() }).parse(req.body);
    if (body.participantId === req.auth!.id) throw new ApiError(400, "VALIDATION_ERROR", "Participant must be another user");
    const participants = [req.auth!.id, body.participantId].sort();
    const pairHash = crypto.createHash("sha256").update(participants.join(":")).digest("hex");
    const conversation = await prisma.privateConversation.upsert({ where: { pairHash }, update: {}, create: { participantAId: participants[0], participantBId: participants[1], pairHash } });
    envelope(res, { id: conversation.id, participantIds: participants });
  } catch (error) { next(error); }
});

app.get("/api/v1/private/conversations", authenticate, async (req: AuthedRequest, res, next) => {
  try {
    const conversations = await prisma.privateConversation.findMany({
      where: { OR: [{ participantAId: req.auth!.id }, { participantBId: req.auth!.id }] },
      orderBy: { createdAt: "desc" },
      include: { messages: { orderBy: [{ createdAt: "desc" }, { id: "desc" }], take: 1, select: { isEncrypted: true, content: true, createdAt: true } } }
    });
    const participantIds = [...new Set(conversations.flatMap((conversation) => [conversation.participantAId, conversation.participantBId]))];
    const participants = await prisma.user.findMany({
      where: { id: { in: participantIds } },
      select: { id: true, username: true, displayName: true }
    });
    envelope(res, conversations.map((conversation) => ({
      id: conversation.id,
      participantIds: [conversation.participantAId, conversation.participantBId],
      participants: [conversation.participantAId, conversation.participantBId]
        .map((id) => participants.find((participant) => participant.id === id))
        .filter((participant) => participant !== undefined),
      lastMessage: conversation.messages[0]
        ? (conversation.messages[0].isEncrypted ? "Encrypted message" : conversation.messages[0].content)
        : null,
      lastMessageAt: conversation.messages[0]?.createdAt.toISOString() ?? null
    })));
  } catch (error) { next(error); }
});

app.get("/api/v1/private/conversations/:conversationId/messages", authenticate, async (req: AuthedRequest, res, next) => {
  try {
    const conversationId = String(req.params.conversationId);
    const conversation = await prisma.privateConversation.findUnique({ where: { id: conversationId } });
    if (!conversation || (conversation.participantAId !== req.auth!.id && conversation.participantBId !== req.auth!.id)) throw new ApiError(403, "FORBIDDEN", "Private conversation access required");
    const messages = await prisma.privateMessage.findMany({ where: { conversationId: conversation.id }, orderBy: [{ createdAt: "desc" }, { id: "desc" }], take: 50 });
    const keyWraps = await prisma.privateKeyWrap.findMany({ where: { messageId: { in: messages.map((m) => m.id) }, recipientUserId: req.auth!.id } });
    envelope(res, { items: messages.map((m) => ({ id: m.id, senderId: m.senderId, isEncrypted: m.isEncrypted, content: m.content, ciphertext: m.ciphertext, iv: m.iv, cipherVersion: m.cipherVersion, createdBucket: m.createdBucket, createdAt: m.createdAt.toISOString(), keyWrap: keyWraps.find((w) => w.messageId === m.id)?.wrappedKey ?? null })), nextCursor: null });
  } catch (error) { next(error); }
});

app.post("/api/v1/private/conversations/:conversationId/messages", authenticate, async (req: AuthedRequest, res, next) => {
  try {
    const conversationId = String(req.params.conversationId);
    const conversation = await prisma.privateConversation.findUnique({ where: { id: conversationId } });
    if (!conversation || (conversation.participantAId !== req.auth!.id && conversation.participantBId !== req.auth!.id)) throw new ApiError(403, "FORBIDDEN", "Private conversation access required");
    const body = z.discriminatedUnion("isEncrypted", [
      z.object({
        isEncrypted: z.literal(true), id: z.string().uuid(), ciphertext: z.string().min(1).max(94600),
        iv: z.string().length(16), aadHash: z.string().length(64), createdBucket: z.number().int().min(0),
        cipherVersion: z.literal("AES-GCM-v1"), plaintextSize: z.number().int().min(1).max(51200),
        keyWraps: z.array(z.object({ recipientUserId: z.string().uuid(), publicKeyId: z.string().uuid(), wrappedKey: z.string().min(1), wrapAlgorithm: z.literal("RSA-OAEP-3072-SHA256") })).length(2)
      }),
      z.object({
        isEncrypted: z.literal(false), id: z.string().uuid(), content: z.string().min(1),
        createdBucket: z.number().int().min(0)
      })
    ]).parse(req.body);
    const participants = [conversation.participantAId, conversation.participantBId];
    const plaintextSize = body.isEncrypted ? body.plaintextSize : Buffer.byteLength(body.content, "utf8");
    if (plaintextSize > 51200) throw new ApiError(422, "VALIDATION_ERROR", "Message exceeds the 50 KB limit");
    if (body.isEncrypted) {
      const recipients = body.keyWraps.map((wrap) => wrap.recipientUserId);
      if (new Set(recipients).size !== participants.length || participants.some((id) => !recipients.includes(id))) {
        throw new ApiError(422, "VALIDATION_ERROR", "Private messages require exactly one key wrap for each participant");
      }
      for (const wrap of body.keyWraps) {
        const publicKey = await prisma.userPublicKey.findFirst({ where: { id: wrap.publicKeyId, userId: wrap.recipientUserId, active: true } });
        if (!publicKey) throw new ApiError(422, "VALIDATION_ERROR", "Private key wrap public key is invalid");
      }
      const canonicalAad = [
        "CRYPTEX/AES-GCM/v1",
        `conversationId=${conversation.id}`,
        `senderId=${req.auth!.id}`,
        `messageId=${body.id}`,
        `createdBucket=${body.createdBucket}`
      ].join("\n");
      const expectedAadHash = crypto.createHash("sha256").update(canonicalAad, "utf8").digest("hex");
      if (body.aadHash !== expectedAadHash) throw new ApiError(422, "VALIDATION_ERROR", "AAD hash does not match canonical message context");
    }
    const message = await prisma.$transaction(async (tx) => {
      const created = await tx.privateMessage.create({ data: body.isEncrypted
        ? { id: body.id, conversationId: conversation.id, senderId: req.auth!.id, isEncrypted: true, ciphertext: body.ciphertext, iv: body.iv, aadHash: body.aadHash, cipherVersion: body.cipherVersion, plaintextSize: body.plaintextSize, createdBucket: body.createdBucket }
        : { id: body.id, conversationId: conversation.id, senderId: req.auth!.id, isEncrypted: false, content: body.content, ciphertext: null, iv: null, aadHash: null, cipherVersion: null, plaintextSize, createdBucket: body.createdBucket }
      });
      if (body.isEncrypted) {
        await tx.privateKeyWrap.createMany({ data: body.keyWraps.map((w) => ({ messageId: created.id, recipientUserId: w.recipientUserId, publicKeyId: w.publicKeyId, wrappedKey: w.wrappedKey, wrapAlgorithm: w.wrapAlgorithm })) });
      }
      return created;
    });
    io.to(`private:${conversation.id}`).emit("chat:private_message", { id: message.id, senderId: message.senderId, isEncrypted: message.isEncrypted, content: message.content, ciphertext: message.ciphertext, iv: message.iv, cipherVersion: message.cipherVersion, createdAt: message.createdAt.toISOString(), conversationId: conversation.id });
    envelope(res, { id: message.id }, 201);
  } catch (error) { next(error); }
});

io.use((socket, next) => {
  const token = socket.handshake.auth?.token;
  if (!token) return next(new Error("UNAUTHORIZED"));
  try {
    const payload = jwt.verify(token, process.env.JWT_ACCESS_SECRET ?? "development-only-secret") as jwt.JwtPayload;
    socket.data.userId = String(payload.sub);
    next();
  } catch {
    next(new Error("UNAUTHORIZED"));
  }
});

io.on("connection", (socket) => {
  socket.join(`user:${socket.data.userId}`);
  socket.on("chat:join_group", async ({ groupId }: { groupId: string }) => {
    const member = await prisma.groupMember.findUnique({ where: { groupId_userId: { groupId, userId: socket.data.userId } } });
    if (member && !member.removedAt) socket.join(`group:${groupId}`);
  });
  socket.on("chat:join_private", async ({ conversationId }: { conversationId: string }) => {
    const conversation = await prisma.privateConversation.findUnique({ where: { id: conversationId } });
    if (conversation && (conversation.participantAId === socket.data.userId || conversation.participantBId === socket.data.userId)) socket.join(`private:${conversationId}`);
  });
});

app.use(errorHandler);

const port = Number(process.env.PORT ?? 4000);
httpServer.listen(port, () => console.log(`CRYPTEX API listening on port ${port}`));
