// src/auth/emailToken.util.js
import crypto from 'crypto';
import { prisma } from '../prisma.js';

const TOKEN_BYTES = 32;          // 256-bit
const TOKEN_TTL_HOURS = 24;      // อายุโทเค็น 24 ชม.

/** สร้างโทเค็น base64url */
export function generateRawToken() {
  // fallback ในกรณี Node รุ่นแปลก ๆ:
  // return crypto.randomBytes(TOKEN_BYTES).toString('base64').replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
  return crypto.randomBytes(TOKEN_BYTES).toString('base64url');
}

/** แฮชโทเค็นด้วย SHA-256 (เก็บเฉพาะแฮชใน DB) */
export function hashToken(raw) {
  return crypto.createHash('sha256').update(raw).digest('hex');
}

/**
 * ออกโทเค็นยืนยันอีเมลใหม่
 * @param {{ userId: number, ip?: string, userAgent?: string }} params
 * @returns {Promise<{ raw: string, expiresAt: Date }>}
 */
export async function issueEmailVerifyToken({ userId, ip, userAgent }) {
  const raw = generateRawToken();
  const tokenHash = hashToken(raw);
  const expiresAt = new Date(Date.now() + TOKEN_TTL_HOURS * 60 * 60 * 1000);

  // ลบโทเค็นเก่าที่ยังไม่ใช้ (optional)
  await prisma.emailVerificationToken.deleteMany({
    where: { userId, usedAt: null, expiresAt: { gt: new Date() } },
  });

  await prisma.emailVerificationToken.create({
    data: { userId, tokenHash, expiresAt, ip, userAgent },
  });

  return { raw, expiresAt };
}

/**
 * ตรวจสอบและ mark ใช้แล้ว (use-once)
 * @param {string} raw
 * @returns {Promise<{ ok: true, user: any } | { ok: false, reason: 'INVALID' | 'USED' | 'EXPIRED' }>}
 */
export async function consumeEmailVerifyToken(raw) {
  const tokenHash = hashToken(raw);

  const rec = await prisma.emailVerificationToken.findFirst({
    where: { tokenHash },
    include: { user: true },
  });

  if (!rec) return { ok: false, reason: 'INVALID' };
  if (rec.usedAt) return { ok: false, reason: 'USED' };
  if (rec.expiresAt <= new Date()) return { ok: false, reason: 'EXPIRED' };

  await prisma.emailVerificationToken.update({
    where: { id: rec.id },
    data: { usedAt: new Date() },
  });

  return { ok: true, user: rec.user };
}
