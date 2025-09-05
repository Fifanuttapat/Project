// backend/src/auth/emailVerify.routes.js  (ESM - JavaScript)
import express from 'express';
import rateLimit, { ipKeyGenerator } from 'express-rate-limit'; // ⬅️ ใช้ ipKeyGenerator
import { z } from 'zod';

import { prisma } from '../prisma.js';
import { requireAuth } from './middleware.js';
import { issueEmailVerifyToken, consumeEmailVerifyToken } from './emailToken.util.js';
import { signAccessToken } from './jwt.js'; // ✅ ใช้ตัวเดียวกับระบบหลัก

const router = express.Router();
const DEV_DEBUG = process.env.EMAIL_VERIFY_DEBUG === '1';

/* ---------- Rate limits ---------- */
// ใช้ userId เป็น key ถ้ามี (กันสแปมจาก user เดียวหลาย IP) — รองรับ IPv6
const resendLimiter = rateLimit({
  windowMs: Number(process.env.EMAIL_VERIFY_RESEND_WINDOW_MS ?? 60_000), // 1 นาที
  max: Number(process.env.EMAIL_VERIFY_RESEND_MAX ?? 1),
  standardHeaders: true,
  legacyHeaders: false,
  // ✅ IPv6-safe: ห้ามใช้ req.ip ตรง ๆ ให้ใช้ ipKeyGenerator
  keyGenerator: (req /*, _res*/) => {
    const uid = req.user?.id;
    if (uid) return `uid:${uid}`;
    const ip = ipKeyGenerator(req);                      // ปลอดภัย IPv6
    const dev = req.get('x-device-id') ?? '';            // ถ้ามี ก็ผูก device
    return `ip:${ip}:${dev}`;
  },
  message: { message: 'Too many verification requests, please try again later.' },
});

// จำกัดความถี่ของ confirm เพื่อลด brute-force token (ใช้ default key = ipKeyGenerator)
const confirmLimiter = rateLimit({
  windowMs: Number(process.env.EMAIL_VERIFY_CONFIRM_WINDOW_MS ?? 60_000),
  max: Number(process.env.EMAIL_VERIFY_CONFIRM_MAX ?? 5),
  standardHeaders: true,
  legacyHeaders: false,
});

/* ---------- DEBUG ---------- */
router.all('/_echo', (_req, res) => res.json({ ok: true, scope: 'emailVerify' }));

/* ---------- POST /auth/email/verify/request (ต้องล็อกอิน) ---------- */
router.post('/request', requireAuth, resendLimiter, async (req, res) => {
  const userId = Number(req.user?.id);
  if (!Number.isFinite(userId)) return res.status(401).json({ message: 'Unauthorized' });

  const user = await prisma.user.findUnique({ where: { id: userId } });
  if (!user) return res.status(404).json({ message: 'User not found' });

  if (user.emailVerifiedAt) {
    return res.status(200).json({ message: 'Already verified' });
  }

  const { raw, expiresAt } = await issueEmailVerifyToken({
    userId,
    ip: req.ip,
    userAgent: req.get('user-agent') || undefined,
  });

  const baseUrl = process.env.APP_PUBLIC_URL || 'http://localhost:3000'; // URL ฝั่งเว็บที่ให้ผู้ใช้กดยืนยัน
  const link = `${baseUrl}/auth/email/verify?token=${encodeURIComponent(raw)}`;

  // ส่งอีเมลถ้ามี mailer ให้บริการ
  try {
    const mod = await import('../lib/mailer.js'); // sendVerifyEmail(to, link)
    if (typeof mod.sendVerifyEmail === 'function') {
      await mod.sendVerifyEmail(user.email, link);
    } else {
      console.warn('[emailVerify] sendVerifyEmail not found; link:', link);
    }
  } catch (e) {
    console.warn('[emailVerify] mail send failed or mailer not present; link:', link, e?.message);
  }

  const payload = { message: 'Verification email sent', expiresAt };
  if (DEV_DEBUG) Object.assign(payload, { token: raw, link }); // โหมด DEV เท่านั้น
  res.json(payload);
});

/* ---------- POST /auth/email/verify/confirm ---------- */
router.post('/confirm', confirmLimiter, async (req, res) => {
  const schema = z.object({ token: z.string().min(20).max(512) });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ message: 'Invalid token', reason: 'BAD_FORMAT', issues: parsed.error.issues });
  }

  const result = await consumeEmailVerifyToken(parsed.data.token);
  if (!result.ok) {
    // ส่งเหตุผลให้ frontend จัด UX ได้ถูก
    return res.status(400).json({
      message:
        result.reason === 'EXPIRED' ? 'Expired token' :
        result.reason === 'USED'    ? 'Token already used' :
        'Invalid token',
      reason: result.reason,
    });
  }

  // ตีตรายืนยัน
  const user = await prisma.user.update({
    where: { id: result.user.id },
    data: { emailVerifiedAt: new Date() },
  });

  // เก็บกวาดโทเค็นที่ยังไม่ได้ใช้
  await prisma.emailVerificationToken.deleteMany({
    where: { userId: user.id, usedAt: null },
  });

  // ✅ ออก access token แบบเดียวกับระบบหลัก + ฝัง email_verified
  const accessToken = signAccessToken({
    sub: user.id,
    email: user.email,
    email_verified: true,
  });

  res.json({ message: 'Email verified', accessToken });
});

export default router;
