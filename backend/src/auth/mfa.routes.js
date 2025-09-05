// src/auth/mfa.routes.js
import express from 'express';
import { z } from 'zod';
import QRCode from 'qrcode';
import bcrypt from 'bcryptjs';
import rateLimit from 'express-rate-limit';
import { AuditAction, AuditStatus, AuditSeverity } from '@prisma/client';

import { prisma } from '../prisma.js';
import { genSecret, verifyTotp, toOtpAuthURL } from '../security/totp.js';
import { encrypt, decrypt } from '../security/crypto.js';
import { generateBackupCodes, hashCodes } from '../security/backupCodes.js';
import { requireAuth } from './middleware.js';

const router = express.Router();

const verifyLimiter = rateLimit({ windowMs: 5 * 60 * 1000, limit: 10, standardHeaders: true, legacyHeaders: false });
const confirmLimiter = rateLimit({ windowMs: 60 * 1000, limit: 5, standardHeaders: true, legacyHeaders: false });

router.post('/totp/initiate', requireAuth, async (req, res) => {
  try {
    const user = req.user;
    const secretBase32 = genSecret();
    const otpauthUrl = toOtpAuthURL({
      userEmail: user.email,
      secretBase32,
      issuer: process.env.OTP_ISSUER || 'PetMatch',
    });

    const secretEnc = encrypt(secretBase32);
    const now = new Date();

    const existing = await prisma.mfaTotpSecret.findUnique({ where: { userId: user.id } });
    if (!existing) {
      await prisma.mfaTotpSecret.create({
        data: {
          userId: user.id,
          secretPendingEnc: secretEnc,
          pendingCreatedAt: now,
          verifiedAt: null,
        },
      });
    } else {
      await prisma.mfaTotpSecret.update({
        where: { userId: user.id },
        data: {
          secretPendingEnc: secretEnc,
          pendingCreatedAt: now,
          verifiedAt: null,
        },
      });
    }

    const qrcodeDataUrl =
      process.env.NODE_ENV !== 'production' ? await QRCode.toDataURL(otpauthUrl) : undefined;

    try {
      await req.audit?.({
        action: AuditAction.AUTH_MFA_ENROLL,
        status: AuditStatus.SUCCESS,
        severity: AuditSeverity.MEDIUM,
        resource: { type: 'user', id: String(user.id), targetUserId: user.id },
        meta: { method: 'TOTP', enrollmentId: String(user.id) },
      });
    } catch {}

    return res.json({
      enrollmentId: String(user.id),
      otpauthUrl,
      qrcodeDataUrl,
    });
  } catch (err) {
    try {
      await req.audit?.({
        action: AuditAction.AUTH_MFA_ENROLL,
        status: AuditStatus.FAILURE,
        severity: AuditSeverity.MEDIUM,
        resource: { type: 'user', id: String(req.user?.id ?? '') || null, targetUserId: req.user?.id ?? null },
        meta: { reason: 'exception' },
      });
    } catch {}
    return res.status(500).json({ message: 'Server error' });
  }
});

router.post('/totp/verify', requireAuth, verifyLimiter, async (req, res) => {
  try {
    const body = z
      .object({
        enrollmentId: z.string().min(1),
        code: z.string().min(1),
      })
      .parse(req.body);

    if (String(req.user.id) !== body.enrollmentId) {
      try {
        await req.audit?.({
          action: AuditAction.AUTH_MFA_VERIFY,
          status: AuditStatus.FAILURE,
          severity: AuditSeverity.MEDIUM,
          resource: { type: 'user', id: String(req.user.id), targetUserId: req.user.id },
          meta: { reason: 'enrollment_mismatch' },
        });
      } catch {}
      return res.status(400).json({ message: 'Invalid enrollmentId' });
    }

    const record = await prisma.mfaTotpSecret.findUnique({ where: { userId: req.user.id } });
    if (!record) {
      try {
        await req.audit?.({
          action: AuditAction.AUTH_MFA_VERIFY,
          status: AuditStatus.FAILURE,
          severity: AuditSeverity.MEDIUM,
          resource: { type: 'user', id: String(req.user.id), targetUserId: req.user.id },
          meta: { reason: 'no_enrollment' },
        });
      } catch {}
      return res.status(400).json({ message: 'No enrollment found' });
    }

    const sourceEnc = record.secretPendingEnc ?? record.secretEnc;
    if (!sourceEnc) {
      try {
        await req.audit?.({
          action: AuditAction.AUTH_MFA_VERIFY,
          status: AuditStatus.FAILURE,
          severity: AuditSeverity.MEDIUM,
          resource: { type: 'user', id: String(req.user.id), targetUserId: req.user.id },
          meta: { reason: 'no_pending_secret' },
        });
      } catch {}
      return res.status(400).json({ message: 'No pending secret' });
    }

    const secretBase32 = decrypt(sourceEnc);
    const ok = verifyTotp({ secretBase32, token: body.code });
    if (!ok) {
      try {
        await req.audit?.({
          action: AuditAction.AUTH_MFA_VERIFY,
          status: AuditStatus.FAILURE,
          severity: AuditSeverity.MEDIUM,
          resource: { type: 'user', id: String(req.user.id), targetUserId: req.user.id },
          meta: { reason: 'invalid_totp' },
        });
      } catch {}
      return res.status(401).json({ message: 'Invalid TOTP' });
    }

    const now = new Date();
    const codes = generateBackupCodes(10);
    const pairs = await hashCodes(codes);

    await prisma.$transaction(async (tx) => {
      await tx.mfaTotpSecret.update({
        where: { userId: req.user.id },
        data: {
          secretEnc: sourceEnc,
          verifiedAt: now,
          secretPendingEnc: null,
          pendingCreatedAt: null,
        },
      });
      await tx.user.update({ where: { id: req.user.id }, data: { mfaEnabledAt: now } });
      await tx.mfaBackupCode.deleteMany({ where: { userId: req.user.id } });
      await tx.mfaBackupCode.createMany({
        data: pairs.map((p) => ({ userId: req.user.id, codeHash: p.hash })),
      });
    });

    try {
      await req.audit?.({
        action: AuditAction.AUTH_MFA_VERIFY,
        status: AuditStatus.SUCCESS,
        severity: AuditSeverity.MEDIUM,
        resource: { type: 'user', id: String(req.user.id), targetUserId: req.user.id },
        meta: { method: 'TOTP', backupCodes: 10 },
      });
    } catch {}

    return res.json({ enabled: true, enabledAt: now.toISOString(), backupCodes: pairs.map((p) => p.code) });
  } catch (err) {
    if (err?.name === 'ZodError') {
      return res.status(400).json({ message: 'Bad request' });
    }
    try {
      await req.audit?.({
        action: AuditAction.AUTH_MFA_VERIFY,
        status: AuditStatus.FAILURE,
        severity: AuditSeverity.MEDIUM,
        resource: { type: 'user', id: String(req.user?.id ?? '') || null, targetUserId: req.user?.id ?? null },
        meta: { reason: 'exception' },
      });
    } catch {}
    return res.status(500).json({ message: 'Server error' });
  }
});

router.get('/backup-codes', requireAuth, async (req, res) => {
  try {
    const remaining = await prisma.mfaBackupCode.count({
      where: { userId: req.user.id, usedAt: null },
    });
    res.json({ remaining });
  } catch (err) {
    res.status(500).json({ message: 'Server error' });
  }
});

router.post('/backup-codes/regenerate', requireAuth, async (req, res) => {
  try {
    const body = z.object({ password: z.string().min(8) }).parse(req.body);
    const user = await prisma.user.findUnique({ where: { id: req.user.id } });
    if (!user) return res.status(404).json({ message: 'User not found' });

    const passwordOk = await bcrypt.compare(body.password, user.passwordHash);
    if (!passwordOk) return res.status(401).json({ message: 'Invalid password' });

    const codes = generateBackupCodes(10);
    const pairs = await hashCodes(codes);
    await prisma.$transaction([
      prisma.mfaBackupCode.deleteMany({ where: { userId: req.user.id } }),
      prisma.mfaBackupCode.createMany({
        data: pairs.map((p) => ({ userId: req.user.id, codeHash: p.hash })),
      }),
    ]);

    res.json({ backupCodes: pairs.map((p) => p.code) });
  } catch (err) {
    if (err?.name === 'ZodError') {
      return res.status(400).json({ message: 'Bad request' });
    }
    res.status(500).json({ message: 'Server error' });
  }
});

router.post('/disable', requireAuth, async (req, res) => {
  try {
    const bodyRaw = req.body || {};
    const parsed = z
      .object({
        password: z.string().min(8),
        codeOrBackup: z.string(),
      })
      .parse({
        password: bodyRaw.password,
        codeOrBackup: bodyRaw.codeOrBackup ?? bodyRaw.code,
      });

    const user = await prisma.user.findUnique({
      where: { id: req.user.id },
      include: { mfaTotpSecret: true },
    });
    if (!user) return res.status(404).json({ message: 'User not found' });

    const passwordOk = await bcrypt.compare(parsed.password, user.passwordHash);
    if (!passwordOk) {
      try {
        await req.audit?.({
          action: AuditAction.AUTH_MFA_VERIFY,
          status: AuditStatus.FAILURE,
          severity: AuditSeverity.MEDIUM,
          resource: { type: 'user', id: String(req.user.id), targetUserId: req.user.id },
          meta: { reason: 'invalid_password', op: 'disable' },
        });
      } catch {}
      return res.status(401).json({ message: 'Invalid password' });
    }

    let ok = false;
    let usedBackup = false;
    if (user.mfaTotpSecret?.secretEnc) {
      const secretBase32 = decrypt(user.mfaTotpSecret.secretEnc);
      ok = verifyTotp({ secretBase32, token: parsed.codeOrBackup });
    }
    if (!ok) {
      const codes = await prisma.mfaBackupCode.findMany({
        where: { userId: user.id, usedAt: null },
      });
      for (const c of codes) {
        if (await bcrypt.compare(parsed.codeOrBackup, c.codeHash)) {
          ok = true;
          usedBackup = true;
          await prisma.mfaBackupCode.update({
            where: { id: c.id },
            data: { usedAt: new Date() },
          });
          break;
        }
      }
    }
    if (!ok) {
      try {
        await req.audit?.({
          action: AuditAction.AUTH_MFA_VERIFY,
          status: AuditStatus.FAILURE,
          severity: AuditSeverity.MEDIUM,
          resource: { type: 'user', id: String(req.user.id), targetUserId: req.user.id },
          meta: { reason: 'invalid_code', op: 'disable' },
        });
      } catch {}
      return res.status(401).json({ message: 'Invalid code' });
    }

    await prisma.$transaction(async (tx) => {
      await tx.user.update({ where: { id: user.id }, data: { mfaEnabledAt: null } });
      await tx.mfaTotpSecret.deleteMany({ where: { userId: user.id } });
      await tx.mfaBackupCode.deleteMany({ where: { userId: user.id } });
    });

    try {
      await req.audit?.({
        action: AuditAction.AUTH_MFA_VERIFY,
        status: AuditStatus.SUCCESS,
        severity: AuditSeverity.MEDIUM,
        resource: { type: 'user', id: String(req.user.id), targetUserId: req.user.id },
        meta: { op: 'disable', usedBackup },
      });
      await req.audit?.({
        action: AuditAction.AUTH_MFA_VERIFY, // record disable as verify-op success
        status: AuditStatus.SUCCESS,
        severity: AuditSeverity.MEDIUM,
        resource: { type: 'user', id: String(req.user.id), targetUserId: req.user.id },
        meta: { op: 'disabled' },
      });
    } catch {}

    res.json({ disabled: true });
  } catch (err) {
    if (err?.name === 'ZodError') {
      return res.status(400).json({ message: 'Bad request' });
    }
    try {
      await req.audit?.({
        action: AuditAction.AUTH_MFA_VERIFY,
        status: AuditStatus.FAILURE,
        severity: AuditSeverity.MEDIUM,
        resource: { type: 'user', id: String(req.user?.id ?? '') || null, targetUserId: req.user?.id ?? null },
        meta: { reason: 'exception', op: 'disable' },
      });
    } catch {}
    res.status(500).json({ message: 'Server error' });
  }
});

router.post('/confirm', confirmLimiter, async (req, res) => {
  try {
    const raw = req.body || {};
    const mfaToken = raw.mfaToken ?? raw.challengeId;
    const code = (raw.codeOrBackup ?? raw.code)?.toString() ?? '';
    const deviceId = raw.deviceId ?? req.get('x-device-id') ?? 'unknown';

    const body = z
      .object({
        mfaToken: z.string().min(1),
        code: z.string().min(1),
        deviceId: z.string().min(1),
      })
      .parse({ mfaToken, code, deviceId });

    const challenge = await prisma.mfaChallenge.findUnique({ where: { id: body.mfaToken } });
    if (!challenge || challenge.usedAt || challenge.expiresAt < new Date()) {
      try {
        await req.audit?.({
          action: AuditAction.AUTH_MFA_VERIFY,
          status: AuditStatus.FAILURE,
          severity: AuditSeverity.MEDIUM,
          meta: { reason: 'invalid_or_expired_challenge' },
        });
      } catch {}
      return res.status(400).json({ message: 'Invalid or expired challenge' });
    }

    const user = await prisma.user.findUnique({
      where: { id: challenge.userId },
      include: { mfaTotpSecret: true },
    });
    if (!user?.mfaEnabledAt) {
      try {
        await req.audit?.({
          action: AuditAction.AUTH_MFA_VERIFY,
          status: AuditStatus.FAILURE,
          severity: AuditSeverity.MEDIUM,
          resource: { type: 'user', id: String(challenge.userId), targetUserId: challenge.userId },
          meta: { reason: 'mfa_not_enabled' },
        });
      } catch {}
      return res.status(400).json({ message: 'MFA not enabled' });
    }

    let ok = false;
    if (user.mfaTotpSecret?.secretEnc) {
      const secretBase32 = decrypt(user.mfaTotpSecret.secretEnc);
      ok = verifyTotp({ secretBase32, token: body.code });
    }
    if (!ok) {
      const codes = await prisma.mfaBackupCode.findMany({
        where: { userId: user.id, usedAt: null },
      });
      for (const c of codes) {
        if (await bcrypt.compare(body.code, c.codeHash)) {
          ok = true;
          await prisma.mfaBackupCode.update({
            where: { id: c.id },
            data: { usedAt: new Date() },
          });
          break;
        }
      }
    }
    if (!ok) {
      try {
        await req.audit?.({
          action: AuditAction.AUTH_MFA_VERIFY,
          status: AuditStatus.FAILURE,
          severity: AuditSeverity.MEDIUM,
          resource: { type: 'user', id: String(user.id), targetUserId: user.id },
          meta: { reason: 'invalid_code', challengeId: challenge.id },
        });
      } catch {}
      return res.status(401).json({ message: 'Invalid code' });
    }

    await prisma.mfaChallenge.update({
      where: { id: challenge.id },
      data: { usedAt: new Date() },
    });

    const { issueTokensForLogin } = await import('./tokens.util.js');
    const tokens = await issueTokensForLogin({
      user,
      deviceId: body.deviceId,
      ip: challenge.ip,
    });

    try {
      await req.audit?.({
        action: AuditAction.AUTH_MFA_VERIFY,
        status: AuditStatus.SUCCESS,
        severity: AuditSeverity.MEDIUM,
        resource: { type: 'user', id: String(user.id), targetUserId: user.id },
        meta: { challengeId: challenge.id, deviceId: body.deviceId },
      });
      await req.audit?.({
        action: AuditAction.AUTH_LOGIN,
        status: AuditStatus.SUCCESS,
        severity: AuditSeverity.MEDIUM,
        resource: { type: 'user', id: String(user.id), targetUserId: user.id },
        meta: { method: 'password+mfa', deviceId: body.deviceId },
      });
    } catch {}

    return res.json(tokens);
  } catch (err) {
    if (err?.name === 'ZodError') {
      return res.status(400).json({ message: 'Bad request' });
    }
    try {
      await req.audit?.({
        action: AuditAction.AUTH_MFA_VERIFY,
        status: AuditStatus.FAILURE,
        severity: AuditSeverity.MEDIUM,
        meta: { reason: 'exception' },
      });
    } catch {}
    return res.status(500).json({ message: 'Server error' });
  }
});

export default router;
