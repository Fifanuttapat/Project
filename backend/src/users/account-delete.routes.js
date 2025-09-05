import express from 'express';
import { z } from 'zod';
import crypto from 'crypto';
import { prisma } from '../prisma.js';
import { verifyPassword } from '../auth/password.js';
import { verifyTotpIfRequired } from '../auth/totp.js';
import { s3DeleteUserObjects } from '../storage/s3-delete.js';
import { revokeAllSessionsForUser } from './sessions.service.js';

const router = express.Router();
const DELETE_GRACE_DAYS = Number(process.env.DELETE_GRACE_DAYS ?? 14);

const DeleteRequestSchema = z.object({
  password: z.string().min(8),
  totp: z.string().length(6).optional(),
  reason: z.string().max(500).optional(),
  mode: z.enum(['schedule', 'immediate']).default('schedule'),
});

const CancelSchema = z.object({
  reason: z.string().max(500).optional(),
});

function nowPlusDays(days) {
  const d = new Date();
  d.setDate(d.getDate() + days);
  return d;
}

function makeDeletedEmail(userId) {
  return `deleted-${userId}-${Date.now()}@example.invalid`;
}

async function audit(userId, event, meta, ip) {
  await prisma.auditLog.create({ data: { userId, event, meta, ip } });
}

async function anonymizeUser(userId) {
  await prisma.$transaction(async (tx) => {
    await tx.user.update({
      where: { id: userId },
      data: {
        email: makeDeletedEmail(userId),
        passwordHash: crypto.randomBytes(32).toString('hex'),
        name: `Deleted User #${userId}`,
        status: 'DELETED',
        deletedAt: new Date(),
        deletionScheduledAt: null,
        deletionReason: null,
      },
    });
  });
}

router.post('/account-delete', async (req, res) => {
  try {
    const parse = DeleteRequestSchema.safeParse(req.body);
    if (!parse.success) return res.status(400).json({ message: parse.error.message });

    const { password, totp, reason, mode } = parse.data;
    const userId = Number(req.user?.id);
    if (!Number.isFinite(userId)) return res.status(401).json({ message: 'Unauthorized' });

    const user = await prisma.user.findUnique({ where: { id: userId } });
    if (!user) return res.status(404).json({ message: 'User not found' });
    if (user.status === 'DELETED') return res.status(409).json({ message: 'Already deleted' });

    const okPass = await verifyPassword(password, user.passwordHash);
    if (!okPass) return res.status(401).json({ message: 'Invalid credentials' });

    const totpOk = await verifyTotpIfRequired(userId, totp);
    if (!totpOk) return res.status(401).json({ message: 'Invalid or missing TOTP' });

    if (mode === 'schedule') {
      const when = nowPlusDays(DELETE_GRACE_DAYS);
      const updated = await prisma.user.update({
        where: { id: userId },
        data: {
          status: 'PENDING_DELETE',
          deletionReason: reason ?? null,
          deletionScheduledAt: when,
        },
        select: { id: true, deletionScheduledAt: true, status: true },
      });

      await revokeAllSessionsForUser(userId);
      await audit(userId, 'ACCOUNT_DELETE_REQUEST', { reason, when }, req.ip);

      return res.json({
        message: 'Account scheduled for deletion',
        deletionScheduledAt: updated.deletionScheduledAt,
        graceDays: DELETE_GRACE_DAYS,
      });
    }

    await anonymizeUser(userId);
    await revokeAllSessionsForUser(userId);

    const assets = await prisma.mediaAsset.findMany({ where: { userId }, select: { key: true } });
    if (assets.length && process.env.S3_BUCKET) {
      await s3DeleteUserObjects(assets.map((a) => a.key));
    }
    if (assets.length) {
      await prisma.mediaAsset.deleteMany({ where: { userId } });
    }

    await audit(userId, 'ACCOUNT_DELETED', { mode: 'immediate' }, req.ip);
    return res.json({ message: 'Account deleted immediately' });
  } catch (err) {
    req.log?.error?.({ err }, 'account-delete failed');
    return res.status(500).json({ message: 'Server error' });
  }
});

router.post('/account-delete/cancel', async (req, res) => {
  try {
    const parse = CancelSchema.safeParse(req.body ?? {});
    if (!parse.success) return res.status(400).json({ message: parse.error.message });

    const userId = Number(req.user?.id);
    if (!Number.isFinite(userId)) return res.status(401).json({ message: 'Unauthorized' });

    const user = await prisma.user.findUnique({ where: { id: userId } });
    if (!user) return res.status(404).json({ message: 'User not found' });
    if (user.status !== 'PENDING_DELETE') {
      return res.status(409).json({ message: 'No pending deletion to cancel' });
    }

    const updated = await prisma.user.update({
      where: { id: userId },
      data: { status: 'ACTIVE', deletionScheduledAt: null, deletionReason: null },
      select: { id: true, status: true },
    });

    await audit(userId, 'ACCOUNT_DELETE_CANCEL', { reason: req.body?.reason }, req.ip);
    return res.json({ message: 'Deletion canceled', status: updated.status });
  } catch (err) {
    req.log?.error?.({ err }, 'account-delete/cancel failed');
    return res.status(500).json({ message: 'Server error' });
  }
});

export default router;
