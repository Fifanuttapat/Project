import express from 'express';
import { z } from 'zod';
import { prisma } from '../prisma.js';
import { rateLimitStrict } from '../middleware/rateLimit.js';
import { enqueueExportJob, enqueueDeleteNow } from '../queues/privacy.queue.js';
import { createToken, sha256 } from '../utils/tokens.js';
import { signStorageUrl } from '../utils/storage.js';
import { sendAccountDeletionConfirm } from '../utils/mailer.js';
import { AuditAction, AuditStatus, AuditSeverity } from '@prisma/client';

const router = express.Router();

// ----- Data Export -----
router.post(
  '/data-export/request',
  rateLimitStrict(
    'export:request',
    Number(process.env.EXPORT_RATE_LIMIT_MAX ?? 1),
    Number(process.env.EXPORT_RATE_LIMIT_WINDOW_MS ?? 604_800_000)
  ),
  async (req, res) => {
    try {
      const userId = Number(req.user.id);

      const active = await prisma.dataExportRequest.findFirst({
        where: { userId, status: { in: ['PENDING', 'PROCESSING'] } },
      });
      if (active) {
        try {
          await req.audit?.({
            action: AuditAction.DATA_EXPORT_REQUEST,
            status: AuditStatus.DENY,
            severity: AuditSeverity.LOW,
            resource: { type: 'user', id: String(userId), targetUserId: userId },
            meta: { reason: 'in_progress', requestId: active.id },
          });
        } catch {}
        return res.status(409).json({ message: 'Export already in progress' });
      }

      const row = await prisma.dataExportRequest.create({
        data: { userId, status: 'PENDING' },
        select: { id: true },
      });

      await enqueueExportJob({ exportId: row.id, userId });

      try {
        await req.audit?.({
          action: AuditAction.DATA_EXPORT_REQUEST,
          status: AuditStatus.SUCCESS,
          severity: AuditSeverity.LOW,
          resource: { type: 'user', id: String(userId), targetUserId: userId },
          meta: { requestId: row.id },
        });
      } catch {}

      res.json({ ok: true, requestId: row.id });
    } catch (err) {
      try {
        await req.audit?.({
          action: AuditAction.DATA_EXPORT_REQUEST,
          status: AuditStatus.FAILURE,
          severity: AuditSeverity.MEDIUM,
          resource: { type: 'user', id: String(req.user?.id ?? '') },
          meta: { reason: 'exception' },
        });
      } catch {}
      res.status(500).json({ message: 'Server error' });
    }
  }
);

router.get('/data-export/status', async (req, res) => {
  try {
    const userId = Number(req.user.id);
    const last = await prisma.dataExportRequest.findFirst({
      where: { userId },
      orderBy: { requestedAt: 'desc' },
      select: { id: true, status: true, expiresAt: true, storageKey: true },
    });
    res.json({ export: last ?? null });
  } catch {
    res.status(500).json({ message: 'Server error' });
  }
});

const DownloadQuery = z.object({ token: z.string().min(16).max(256) });
router.get('/data-export/download', async (req, res) => {
  try {
    const { token } = DownloadQuery.parse(req.query);
    const userId = Number(req.user.id);
    const hashed = sha256(token);

    const row = await prisma.dataExportRequest.findFirst({
      where: { userId, tokenHash: hashed, status: 'READY', expiresAt: { gt: new Date() } },
    });
    if (!row?.storageKey) {
      try {
        await req.audit?.({
          action: AuditAction.DATA_EXPORT_DOWNLOAD,
          status: AuditStatus.FAILURE,
          severity: AuditSeverity.LOW,
          resource: { type: 'user', id: String(userId), targetUserId: userId },
          meta: { reason: 'invalid_or_expired' },
        });
      } catch {}
      return res.status(404).json({ message: 'Invalid or expired token' });
    }

    const url = await signStorageUrl(row.storageKey, Number(process.env.EXPORT_DOWNLOAD_URL_TTL_SEC ?? 300));

    try {
      await req.audit?.({
        action: AuditAction.DATA_EXPORT_DOWNLOAD,
        status: AuditStatus.SUCCESS,
        severity: AuditSeverity.MEDIUM,
        resource: { type: 'user', id: String(userId), targetUserId: userId },
        meta: { exportId: row.id },
      });
    } catch {}

    res.json({ url });
  } catch (err) {
    try {
      await req.audit?.({
        action: AuditAction.DATA_EXPORT_DOWNLOAD,
        status: AuditStatus.FAILURE,
        severity: AuditSeverity.MEDIUM,
        resource: { type: 'user', id: String(req.user?.id ?? '') },
        meta: { reason: 'exception' },
      });
    } catch {}
    res.status(500).json({ message: 'Server error' });
  }
});

router.post('/data-export/cancel', async (req, res) => {
  try {
    const userId = Number(req.user.id);
    const last = await prisma.dataExportRequest.findFirst({
      where: { userId, status: { in: ['PENDING', 'PROCESSING'] } },
      orderBy: { requestedAt: 'desc' },
      select: { id: true },
    });
    if (!last) return res.status(404).json({ message: 'No active export' });

    await prisma.dataExportRequest.update({ where: { id: last.id }, data: { status: 'CANCELED' } });

    try {
      await req.audit?.({
        action: AuditAction.DATA_EXPORT_REQUEST,
        status: AuditStatus.SUCCESS,
        severity: AuditSeverity.LOW,
        resource: { type: 'user', id: String(userId), targetUserId: userId },
        meta: { canceled: true, requestId: last.id },
      });
    } catch {}

    res.json({ ok: true });
  } catch (err) {
    try {
      await req.audit?.({
        action: AuditAction.DATA_EXPORT_REQUEST,
        status: AuditStatus.FAILURE,
        severity: AuditSeverity.MEDIUM,
        resource: { type: 'user', id: String(req.user?.id ?? '') },
        meta: { reason: 'exception' },
      });
    } catch {}
    res.status(500).json({ message: 'Server error' });
  }
});

// ----- Account Delete -----
const DeleteBody = z.object({
  password: z.string().min(8),
  mode: z.enum(['schedule', 'immediate']).default('schedule'),
  reason: z.string().max(500).optional(),
});

router.post(
  '/account-delete',
  rateLimitStrict(
    'delete:request',
    Number(process.env.ACCOUNT_DELETE_RATE_LIMIT_MAX ?? 5),
    Number(process.env.ACCOUNT_DELETE_RATE_LIMIT_WINDOW_MS ?? 86_400_000)
  ),
  async (req, res) => {
    try {
      const userId = Number(req.user.id);
      const body = DeleteBody.parse(req.body);

      const user = await prisma.user.findUnique({ where: { id: userId } });
      if (!user) return res.status(401).json({ message: 'Unauthorized' });

      const plain = createToken();
      const hashed = sha256(plain);
      const ttlHours = Number(process.env.DELETE_CONFIRM_TTL_HOURS ?? 24);

      await prisma.accountDeletion.upsert({
        where: { userId },
        update: {
          status: 'REQUESTED',
          mode: body.mode,
          reason: body.reason ?? null,
          confirmTokenHash: hashed,
          tokenExpiresAt: new Date(Date.now() + ttlHours * 3600 * 1000),
          requestedAt: new Date(),
        },
        create: {
          userId,
          status: 'REQUESTED',
          mode: body.mode,
          reason: body.reason ?? null,
          confirmTokenHash: hashed,
          tokenExpiresAt: new Date(Date.now() + ttlHours * 3600 * 1000),
        },
      });

      await sendAccountDeletionConfirm(user.email, plain);

      try {
        await req.audit?.({
          action: AuditAction.ACCOUNT_DELETE_SCHEDULE,
          status: AuditStatus.SUCCESS,
          severity: AuditSeverity.MEDIUM,
          resource: { type: 'user', id: String(userId), targetUserId: userId },
          meta: { phase: 'request', mode: body.mode },
        });
      } catch {}

      res.json({
        ok: true,
        ...(process.env.PRIVACY_DEBUG === '1' ? { debugToken: plain } : {}),
      });
    } catch (err) {
      try {
        await req.audit?.({
          action: AuditAction.ACCOUNT_DELETE_SCHEDULE,
          status: AuditStatus.FAILURE,
          severity: AuditSeverity.MEDIUM,
          resource: { type: 'user', id: String(req.user?.id ?? '') },
          meta: { phase: 'request', reason: 'exception' },
        });
      } catch {}
      res.status(500).json({ message: 'Server error' });
    }
  }
);

const ConfirmBody = z.object({ token: z.string().min(16) });
router.post('/account-delete/confirm', async (req, res) => {
  try {
    const userId = Number(req.user.id);
    const { token } = ConfirmBody.parse(req.body);

    const row = await prisma.accountDeletion.findUnique({ where: { userId } });
    if (!row?.confirmTokenHash || !row?.tokenExpiresAt) {
      try {
        await req.audit?.({
          action: AuditAction.ACCOUNT_DELETE_SCHEDULE,
          status: AuditStatus.FAILURE,
          severity: AuditSeverity.LOW,
          resource: { type: 'user', id: String(userId), targetUserId: userId },
          meta: { phase: 'confirm', reason: 'invalid_request' },
        });
      } catch {}
      return res.status(400).json({ message: 'Invalid request' });
    }
    if (row.tokenExpiresAt < new Date()) {
      try {
        await req.audit?.({
          action: AuditAction.ACCOUNT_DELETE_SCHEDULE,
          status: AuditStatus.FAILURE,
          severity: AuditSeverity.LOW,
          resource: { type: 'user', id: String(userId), targetUserId: userId },
          meta: { phase: 'confirm', reason: 'token_expired' },
        });
      } catch {}
      return res.status(400).json({ message: 'Token expired' });
    }
    if (row.confirmTokenHash !== sha256(token)) {
      try {
        await req.audit?.({
          action: AuditAction.ACCOUNT_DELETE_SCHEDULE,
          status: AuditStatus.FAILURE,
          severity: AuditSeverity.LOW,
          resource: { type: 'user', id: String(userId), targetUserId: userId },
          meta: { phase: 'confirm', reason: 'token_mismatch' },
        });
      } catch {}
      return res.status(400).json({ message: 'Invalid token' });
    }

    if (row.mode === 'schedule') {
      const graceDays = Number(process.env.DELETE_GRACE_DAYS ?? 14);
      const graceEndsAt = new Date(Date.now() + graceDays * 24 * 3600 * 1000);

      await prisma.$transaction([
        prisma.accountDeletion.update({
          where: { userId },
          data: {
            status: 'SCHEDULED',
            confirmedAt: new Date(),
            graceEndsAt,
            confirmTokenHash: null,
            tokenExpiresAt: null,
          },
        }),
        prisma.user.update({
          where: { id: userId },
          data: { deletionScheduledAt: graceEndsAt },
        }),
      ]);

      try {
        await req.audit?.({
          action: AuditAction.ACCOUNT_DELETE_SCHEDULE,
          status: AuditStatus.SUCCESS,
          severity: AuditSeverity.HIGH,
          resource: { type: 'user', id: String(userId), targetUserId: userId },
          meta: { graceEndsAt: graceEndsAt.toISOString() },
        });
      } catch {}

      return res.json({ ok: true, status: 'SCHEDULED', graceEndsAt });
    }

    await prisma.accountDeletion.update({
      where: { userId },
      data: { status: 'CONFIRMED', confirmedAt: new Date(), confirmTokenHash: null, tokenExpiresAt: null },
    });
    await enqueueDeleteNow({ userId });

    try {
      await req.audit?.({
        action: AuditAction.ACCOUNT_DELETE_EXECUTE,
        status: AuditStatus.SUCCESS,
        severity: AuditSeverity.CRITICAL,
        resource: { type: 'user', id: String(userId), targetUserId: userId },
        meta: { mode: 'immediate' },
      });
    } catch {}

    res.json({ ok: true, status: 'CONFIRMED' });
  } catch (err) {
    try {
      await req.audit?.({
        action: AuditAction.ACCOUNT_DELETE_SCHEDULE,
        status: AuditStatus.FAILURE,
        severity: AuditSeverity.MEDIUM,
        resource: { type: 'user', id: String(req.user?.id ?? '') },
        meta: { phase: 'confirm', reason: 'exception' },
      });
    } catch {}
    res.status(500).json({ message: 'Server error' });
  }
});

router.post('/account-delete/cancel', async (req, res) => {
  try {
    const userId = Number(req.user.id);
    const row = await prisma.accountDeletion.findUnique({ where: { userId } });
    if (!row || row.status !== 'SCHEDULED' || !row.graceEndsAt || row.graceEndsAt < new Date()) {
      try {
        await req.audit?.({
          action: AuditAction.ACCOUNT_DELETE_CANCEL,
          status: AuditStatus.FAILURE,
          severity: AuditSeverity.LOW,
          resource: { type: 'user', id: String(userId), targetUserId: userId },
          meta: { reason: 'not_cancelable' },
        });
      } catch {}
      return res.status(400).json({ message: 'Cannot cancel' });
    }
    await prisma.$transaction([
      prisma.accountDeletion.update({ where: { userId }, data: { status: 'CANCELED', graceEndsAt: null } }),
      prisma.user.update({ where: { id: userId }, data: { deletionScheduledAt: null } }),
    ]);

    try {
      await req.audit?.({
        action: AuditAction.ACCOUNT_DELETE_CANCEL,
        status: AuditStatus.SUCCESS,
        severity: AuditSeverity.MEDIUM,
        resource: { type: 'user', id: String(userId), targetUserId: userId },
      });
    } catch {}

    res.json({ ok: true, status: 'CANCELED' });
  } catch (err) {
    try {
      await req.audit?.({
        action: AuditAction.ACCOUNT_DELETE_CANCEL,
        status: AuditStatus.FAILURE,
        severity: AuditSeverity.MEDIUM,
        resource: { type: 'user', id: String(req.user?.id ?? '') },
        meta: { reason: 'exception' },
      });
    } catch {}
    res.status(500).json({ message: 'Server error' });
  }
});

export default router;
