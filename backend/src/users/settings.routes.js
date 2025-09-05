// backend/src/users/settings.routes.js (ESM)
import express from 'express';
import rateLimit from 'express-rate-limit';
import { z } from 'zod';
import { prisma } from '../prisma.js';
import { AuditAction, AuditStatus, AuditSeverity } from '@prisma/client';

const router = express.Router();

const limiter = rateLimit({
  windowMs: Number(process.env.USER_SETTINGS_RATE_WINDOW_MS ?? 10 * 60 * 1000),
  max: Number(process.env.USER_SETTINGS_RATE_MAX ?? 60),
  standardHeaders: true,
  legacyHeaders: false,
});
router.use(limiter);

const SettingsUpdateSchema = z
  .object({
    discoverable: z.boolean().optional(),
    profileVisibility: z.enum(['EVERYONE', 'MATCHES', 'NOBODY']).optional(),
    allowMessagesFrom: z.enum(['EVERYONE', 'MATCHES', 'NOBODY']).optional(),
    maxDistanceKm: z.number().int().min(1).max(500).optional(),
    shareApproxLocation: z.boolean().optional(),
    locationFuzzMeters: z.number().int().min(0).max(50000).optional(),
    showOnlineStatus: z.boolean().optional(),
    allowDataExport: z.boolean().optional(),
    showAge: z.boolean().optional(),
    showDistance: z.boolean().optional(),
  })
  .refine((obj) => Object.keys(obj).length > 0, { message: 'No changes provided' });

router.get('/', async (req, res) => {
  try {
    const userId = Number(req.user?.id);
    if (!Number.isFinite(userId)) return res.status(401).json({ message: 'Unauthorized' });

    const settings = await prisma.userSettings.upsert({
      where: { userId },
      create: { userId },
      update: {},
    });

    return res.json({ settings });
  } catch {
    return res.status(500).json({ message: 'Server error' });
  }
});

router.patch('/', async (req, res) => {
  try {
    const userId = Number(req.user?.id);
    if (!Number.isFinite(userId)) return res.status(401).json({ message: 'Unauthorized' });

    const parsed = SettingsUpdateSchema.safeParse(req.body);
    if (!parsed.success) {
      try {
        await req.audit?.({
          action: AuditAction.USER_SETTINGS_UPDATE,
          status: AuditStatus.FAILURE,
          severity: AuditSeverity.LOW,
          resource: { type: 'user', id: String(userId), targetUserId: userId },
          meta: { reason: 'validation_failed', issues: parsed.error.issues },
        });
      } catch {}
      return res.status(400).json({ message: 'Validation failed', issues: parsed.error.issues });
    }

    await prisma.userSettings.upsert({
      where: { userId },
      create: { userId },
      update: {},
    });

    const before = await prisma.userSettings.findUnique({ where: { userId } });

    const after = await prisma.userSettings.update({
      where: { userId },
      data: parsed.data,
    });

    const changedKeys = Object.keys(parsed.data);
    const changes = changedKeys.map((k) => ({
      key: k,
      from: before?.[k],
      to: after?.[k],
    }));

    try {
      await req.audit?.({
        action: AuditAction.USER_SETTINGS_UPDATE,
        status: AuditStatus.SUCCESS,
        severity: AuditSeverity.LOW,
        resource: { type: 'user', id: String(userId), targetUserId: userId },
        meta: { changed: changes },
      });
    } catch {}

    return res.json({ settings: after, updated: changedKeys });
  } catch {
    try {
      await req.audit?.({
        action: AuditAction.USER_SETTINGS_UPDATE,
        status: AuditStatus.FAILURE,
        severity: AuditSeverity.MEDIUM,
        meta: { reason: 'exception' },
      });
    } catch {}
    return res.status(500).json({ message: 'Failed to update settings' });
  }
});

export default router;
