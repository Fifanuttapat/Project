// backend/src/auth/password.routes.js
import express from 'express';
import crypto from 'crypto';
import bcrypt from 'bcryptjs';
import nodemailer from 'nodemailer';
import rateLimit from 'express-rate-limit';
import { z } from 'zod';
import { prisma } from '../prisma.js';
import { AuditAction, AuditStatus, AuditSeverity } from '@prisma/client';

const router = express.Router();

const APP_URL = process.env.APP_URL || 'http://localhost:5173';
const API_URL = process.env.API_URL || 'http://localhost:3001';
const RESET_TTL_MIN = Number(process.env.PASSWORD_RESET_TTL_MIN || 30);
const FROM = process.env.PASSWORD_RESET_FROM || 'no-reply@example.com';
const DEBUG = process.env.PASSWORD_RESET_DEBUG === '1';
const MAILER_DISABLED = process.env.MAILER_DISABLED === '1';

const transporter = nodemailer.createTransport({
  host: process.env.SMTP_HOST,
  port: Number(process.env.SMTP_PORT || 587),
  secure: false,
  auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS },
});

function generateToken() {
  return crypto.randomBytes(32).toString('hex');
}
function hashToken(token) {
  return crypto.createHash('sha256').update(token).digest('hex');
}
function addMinutes(date, minutes) {
  return new Date(date.getTime() + minutes * 60 * 1000);
}

async function sendResetEmail({ to, token }) {
  if (MAILER_DISABLED) return;
  const uiLink = `${APP_URL}/reset-password?token=${token}`;
  const apiFallback = `${API_URL}/auth/reset`;
  const html = `
    <p>คุณขอรีเซ็ตรหัสผ่านสำหรับบัญชีของคุณ</p>
    <p><a href="${uiLink}">คลิกที่นี่เพื่อรีเซ็ตรหัสผ่าน</a></p>
    <p>ลิงก์นี้จะหมดอายุใน ${RESET_TTL_MIN} นาที</p>
    <hr/>
    <p>หากลิงก์คลิกไม่ได้ ให้คัดลอกไปวาง: ${uiLink}</p>
    <p>หรือเรียก API: POST ${apiFallback} ด้วย { token, password }</p>
  `;
  await transporter.sendMail({ from: FROM, to, subject: 'Reset your password', html });
}

const forgotLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 5,
  standardHeaders: true,
  legacyHeaders: false,
});
const resetLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
});

const forgotSchema = z.object({
  email: z.string().email().max(255),
});
const resetSchema = z.object({
  token: z.string().min(10).max(256),
  password: z.string().min(8).max(128),
});

// POST /auth/forgot
router.post('/forgot', forgotLimiter, async (req, res) => {
  try {
    const parsed = forgotSchema.safeParse(req.body);
    if (!parsed.success) {
      try {
        await req.audit?.({
          action: AuditAction.USER_CHANGE_PASSWORD,
          status: AuditStatus.FAILURE,
          severity: AuditSeverity.LOW,
          meta: { via: 'reset_link', stage: 'request', reason: 'bad_request' },
        });
      } catch {}
      return res.status(400).json({ message: 'Invalid payload' });
    }
    const { email } = parsed.data;

    const user = await prisma.user.findUnique({ where: { email }, select: { id: true, email: true } });
    const genericMessage = 'If the email exists, a reset link has been sent.';

    if (!user) {
      try {
        await req.audit?.({
          action: AuditAction.USER_CHANGE_PASSWORD,
          status: AuditStatus.SUCCESS,
          severity: AuditSeverity.LOW,
          resource: { type: 'user', id: email },
          meta: { via: 'reset_link', stage: 'request', note: 'email_not_found' },
        });
      } catch {}
      await new Promise(r => setTimeout(r, 250));
      return res.json({ message: genericMessage });
    }

    await prisma.passwordResetToken.deleteMany({ where: { userId: user.id, usedAt: null } });

    const token = generateToken();
    const tokenHash = hashToken(token);
    const expiresAt = addMinutes(new Date(), RESET_TTL_MIN);

    await prisma.passwordResetToken.create({
      data: { userId: user.id, tokenHash, expiresAt },
    });

    await sendResetEmail({ to: user.email, token });

    try {
      await req.audit?.({
        action: AuditAction.USER_CHANGE_PASSWORD,
        status: AuditStatus.SUCCESS,
        severity: AuditSeverity.MEDIUM,
        resource: { type: 'user', id: String(user.id), targetUserId: user.id },
        meta: { via: 'reset_link', stage: 'request', ttlMin: RESET_TTL_MIN },
      });
    } catch {}

    if (DEBUG || MAILER_DISABLED) {
      return res.json({
        message: genericMessage,
        debug: { token, resetUrl: `${APP_URL}/reset-password?token=${token}` },
      });
    }

    return res.json({ message: genericMessage });
  } catch (err) {
    try {
      await req.audit?.({
        action: AuditAction.USER_CHANGE_PASSWORD,
        status: AuditStatus.FAILURE,
        severity: AuditSeverity.MEDIUM,
        meta: { via: 'reset_link', stage: 'request', reason: 'exception' },
      });
    } catch {}
    req.log?.error?.({ err }, 'forgot failed');
    return res.status(500).json({ message: 'Something went wrong' });
  }
});

// POST /auth/reset
router.post('/reset', resetLimiter, async (req, res) => {
  try {
    const parsed = resetSchema.safeParse(req.body);
    if (!parsed.success) {
      try {
        await req.audit?.({
          action: AuditAction.USER_CHANGE_PASSWORD,
          status: AuditStatus.FAILURE,
          severity: AuditSeverity.LOW,
          meta: { via: 'reset_link', stage: 'confirm', reason: 'bad_request' },
        });
      } catch {}
      return res.status(400).json({ message: 'Invalid payload' });
    }

    const { token, password } = parsed.data;
    const tokenHash = hashToken(token);
    const prt = await prisma.passwordResetToken.findUnique({
      where: { tokenHash },
      include: { user: true },
    });

    const now = new Date();
    if (!prt || prt.usedAt || prt.expiresAt <= now) {
      try {
        await req.audit?.({
          action: AuditAction.USER_CHANGE_PASSWORD,
          status: AuditStatus.FAILURE,
          severity: AuditSeverity.MEDIUM,
          resource: prt?.userId ? { type: 'user', id: String(prt.userId), targetUserId: prt.userId } : undefined,
          meta: { via: 'reset_link', stage: 'confirm', reason: 'invalid_or_expired_token' },
        });
      } catch {}
      return res.status(400).json({ message: 'Invalid or expired token' });
    }

    const newHash = await bcrypt.hash(password, Number(process.env.BCRYPT_SALT_ROUNDS || 12));

    await prisma.$transaction(async (tx) => {
      await tx.user.update({ where: { id: prt.userId }, data: { passwordHash: newHash, tokenVersion: { increment: 1 } } });
      await tx.passwordResetToken.update({ where: { id: prt.id }, data: { usedAt: now } });
      await tx.passwordResetToken.deleteMany({ where: { userId: prt.userId, usedAt: null, id: { not: prt.id } } });
      await tx.session.updateMany({
        where: { userId: prt.userId, revokedAt: null, expiresAt: { gt: now } },
        data: { revokedAt: now },
      });
    });

    try {
      await req.audit?.({
        action: AuditAction.USER_CHANGE_PASSWORD,
        status: AuditStatus.SUCCESS,
        severity: AuditSeverity.MEDIUM,
        resource: { type: 'user', id: String(prt.userId), targetUserId: prt.userId },
        meta: { via: 'reset_link', stage: 'confirm', sessionsRevoked: true },
      });
    } catch {}

    return res.json({ message: 'Password has been reset. Please log in again.' });
  } catch (err) {
    try {
      await req.audit?.({
        action: AuditAction.USER_CHANGE_PASSWORD,
        status: AuditStatus.FAILURE,
        severity: AuditSeverity.MEDIUM,
        meta: { via: 'reset_link', stage: 'confirm', reason: 'exception' },
      });
    } catch {}
    req.log?.error?.({ err }, 'reset failed');
    return res.status(500).json({ message: 'Something went wrong' });
  }
});

export default router;
