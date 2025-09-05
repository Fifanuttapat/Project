// backend/src/auth/jwt.js
import jwt from "jsonwebtoken";
import crypto from "node:crypto";
import { prisma } from "../prisma.js";

const ACCESS_SECRET = process.env.ACCESS_TOKEN_SECRET || process.env.JWT_ACCESS_SECRET;
const REFRESH_SECRET = process.env.REFRESH_TOKEN_SECRET || process.env.JWT_REFRESH_SECRET;

const ACCESS_TTL = process.env.ACCESS_TOKEN_TTL || process.env.ACCESS_EXPIRES || "15m";
const REFRESH_TTL = process.env.REFRESH_TOKEN_TTL || process.env.REFRESH_EXPIRES || "7d";
const SESSION_TTL_DAYS = Number(process.env.SESSION_TTL_DAYS ?? 7);

function ensureSecrets() {
  if (!ACCESS_SECRET || !REFRESH_SECRET) {
    const missing = [];
    if (!ACCESS_SECRET) missing.push("ACCESS_TOKEN_SECRET/JWT_ACCESS_SECRET");
    if (!REFRESH_SECRET) missing.push("REFRESH_TOKEN_SECRET/JWT_REFRESH_SECRET");
    throw new Error(`Missing JWT secrets: ${missing.join(", ")}`);
  }
}
function sha256(s) {
  return crypto.createHash("sha256").update(s).digest("hex");
}
function parseDurationMs(s) {
  if (typeof s === "number") return s;
  const m = String(s).trim().match(/^(\d+)\s*(ms|s|m|h|d)?$/i);
  if (!m) return 0;
  const n = Number(m[1]);
  const u = (m[2] || "s").toLowerCase();
  const map = { ms: 1, s: 1000, m: 60_000, h: 3_600_000, d: 86_400_000 };
  return n * (map[u] ?? 1000);
}
function addMs(date, ms) {
  return new Date(date.getTime() + ms);
}

export function signAccessToken(payload = {}, opts = {}) {
  ensureSecrets();
  const shaped = {
    ...(payload.sub !== undefined ? { sub: String(payload.sub) } : {}),
    ...(payload.sid !== undefined ? { sid: String(payload.sid) } : {}),
    ...(payload.tv !== undefined ? { tv: payload.tv } : {}),
    ...(payload.email ? { email: payload.email } : {}),
    ...(payload.deviceId ? { deviceId: payload.deviceId } : {}),
  };
  return jwt.sign(shaped, ACCESS_SECRET, { expiresIn: ACCESS_TTL, ...opts });
}

export function signRefreshToken(payload = {}, opts = {}) {
  ensureSecrets();
  const shaped = {
    ...(payload.sub !== undefined ? { sub: String(payload.sub) } : {}),
    ...(payload.sid !== undefined ? { sid: String(payload.sid) } : {}),
    ...(payload.rtJti ? { rtJti: payload.rtJti } : {}),
    ...(payload.email ? { email: payload.email } : {}),
    ...(payload.deviceId ? { deviceId: payload.deviceId } : {}),
  };
  return jwt.sign(shaped, REFRESH_SECRET, { expiresIn: REFRESH_TTL, ...opts });
}

export function verifyAccessToken(token, opts = {}) {
  ensureSecrets();
  return jwt.verify(token, ACCESS_SECRET, { ...opts });
}
export function verifyRefreshToken(token, opts = {}) {
  ensureSecrets();
  return jwt.verify(token, REFRESH_SECRET, { ...opts });
}
export function decode(token) {
  return jwt.decode(token);
}

export async function createSessionAndTokens({
  userId,
  email,
  deviceId,
  userAgent,
  ip,
  tokenVersion = 0,
}) {
  const now = new Date();
  const expiresAt = addMs(now, SESSION_TTL_DAYS * 24 * 60 * 60 * 1000);
  const session = await prisma.session.create({
    data: {
      userId,
      deviceId,
      userAgent,
      ip,
      expiresAt,
      refreshTokenHash: "pending",
    },
    select: {
      id: true,
      rtJti: true,
    },
  });

  const accessToken = signAccessToken(
    { sub: userId, sid: session.id, tv: tokenVersion, email, deviceId },
    {}
  );
  const refreshToken = signRefreshToken(
    { sub: userId, sid: session.id, rtJti: session.rtJti, email, deviceId },
    {}
  );
  const refreshTokenHash = sha256(refreshToken);

  await prisma.session.update({
    where: { id: session.id },
    data: { refreshTokenHash },
  });

  return { accessToken, refreshToken, sessionId: session.id };
}

export async function rotateRefreshToken(presentedToken, { userAgent, ip, deviceId }) {
  let payload;
  try {
    payload = verifyRefreshToken(presentedToken);
  } catch (e) {
    throw new Error("Invalid refresh token");
  }

  const sid = Number(payload.sid);
  const userId = Number(payload.sub);
  const rtJti = String(payload.rtJti || "");
  if (!sid || !userId || !rtJti) throw new Error("Malformed refresh token");

  const session = await prisma.session.findUnique({
    where: { id: sid },
  });
  if (!session || session.userId !== userId) throw new Error("Session not found");
  if (session.revokedAt) throw new Error("Session revoked");
  if (new Date(session.expiresAt).getTime() < Date.now()) throw new Error("Session expired");

  const hash = sha256(presentedToken);
  if (hash !== session.refreshTokenHash || rtJti !== session.rtJti) {
    await prisma.session.update({
      where: { id: sid },
      data: { compromised: true, revokedAt: new Date() },
    });
    throw new Error("Refresh token reuse detected");
  }

  const nextRtJti = crypto.randomUUID();
  const nextAccess = signAccessToken(
    { sub: userId, sid, tv: undefined, email: payload.email, deviceId: deviceId || session.deviceId },
    {}
  );
  const nextRefresh = signRefreshToken(
    {
      sub: userId,
      sid,
      rtJti: nextRtJti,
      email: payload.email,
      deviceId: deviceId || session.deviceId,
    },
    {}
  );

  await prisma.session.update({
    where: { id: sid },
    data: {
      rtJti: nextRtJti,
      refreshTokenHash: sha256(nextRefresh),
      rotatedAt: new Date(),
      userAgent: userAgent ?? session.userAgent,
      ip: ip ?? session.ip,
      deviceId: deviceId ?? session.deviceId,
      expiresAt: addMs(new Date(), SESSION_TTL_DAYS * 24 * 60 * 60 * 1000),
    },
  });

  return { accessToken: nextAccess, refreshToken: nextRefresh, sessionId: sid };
}

export async function revokeSession(sessionId) {
  await prisma.session.update({
    where: { id: Number(sessionId) },
    data: { revokedAt: new Date() },
  });
}

export async function revokeAllSessionsForUser(userId) {
  await prisma.session.updateMany({
    where: { userId: Number(userId), revokedAt: null },
    data: { revokedAt: new Date() },
  });
}
