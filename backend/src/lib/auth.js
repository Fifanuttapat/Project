// src/lib/auth.js
import jwt from "jsonwebtoken";
import crypto from "crypto";
import bcrypt from "bcryptjs";
import { PrismaClient } from "@prisma/client";
const prisma = new PrismaClient();

const ACCESS_TTL = "15m";
const REFRESH_TTL = "30d";
const ACCESS_SECRET = process.env.ACCESS_SECRET;
const REFRESH_SECRET = process.env.REFRESH_SECRET;

export function newJti() {
  return crypto.randomUUID();
}

export function signAccessToken(user, sessionId) {
  return jwt.sign(
    { sub: user.id, sid: sessionId, tv: user.tokenVersion },
    ACCESS_SECRET,
    { expiresIn: ACCESS_TTL }
  );
}

export function signRefreshToken(user, sessionId, jti) {
  return jwt.sign(
    { sub: user.id, sid: sessionId, jti, tv: user.tokenVersion },
    REFRESH_SECRET,
    { expiresIn: REFRESH_TTL }
  );
}

export function verifyAccess(token) {
  return jwt.verify(token, ACCESS_SECRET);
}

export function verifyRefresh(token) {
  return jwt.verify(token, REFRESH_SECRET);
}

export async function hashRt(plain) {
  const salt = await bcrypt.genSalt(12);
  return bcrypt.hash(plain, salt);
}

export async function compareRt(hash, plain) {
  return bcrypt.compare(plain, hash);
}
