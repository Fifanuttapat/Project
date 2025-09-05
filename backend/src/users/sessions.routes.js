// backend/src/users/sessions.routes.js (ESM)
import express from 'express';
import { z } from 'zod';
import { prisma } from '../prisma.js';
import { requireAuth } from '../auth/middleware.js';
import { AuditAction, AuditStatus, AuditSeverity } from '@prisma/client';

const router = express.Router();

// ต้องล็อกอินก่อนทุก endpoint
router.use(requireAuth);

/**
 * GET /users/sessions
 * คืนเฉพาะ sessions ที่ยังไม่ถูก revoke และยังไม่หมดอายุ
 */
router.get('/', async (req, res) => {
  try {
    const userId = Number(req.user?.id);
    if (!Number.isFinite(userId)) {
      return res.status(401).json({ message: 'Unauthorized' });
    }

    const sessions = await prisma.session.findMany({
      where: {
        userId,
        revokedAt: null,
        expiresAt: { gt: new Date() },
      },
      orderBy: { createdAt: 'desc' },
      select: {
        id: true,
        deviceId: true,
        userAgent: true,
        ip: true,
        createdAt: true,
        rotatedAt: true,
        expiresAt: true,
        compromised: true,
      },
    });

    res.json({ sessions });
  } catch (err) {
    res.status(500).json({ message: 'Server error' });
  }
});

/**
 * POST /users/sessions/revoke
 * body: { sessionId: number }
 * ยกเลิก (logout) session ใดๆ ที่เป็นของผู้ใช้เอง
 */
router.post('/revoke', async (req, res) => {
  try {
    const parsed = z
      .object({ sessionId: z.coerce.number().int().positive() })
      .safeParse(req.body);

    if (!parsed.success) {
      try {
        await req.audit?.({
          action: AuditAction.AUTH_LOGOUT,
          status: AuditStatus.FAILURE,
          severity: AuditSeverity.LOW,
          resource: { type: 'user', id: String(req.user?.id ?? ''), targetUserId: Number(req.user?.id) || null },
          meta: { reason: 'bad_request', issues: parsed.error.issues },
        });
      } catch {}
      return res.status(400).json({ message: 'Bad request' });
    }

    const userId = Number(req.user?.id);
    if (!Number.isFinite(userId)) {
      return res.status(401).json({ message: 'Unauthorized' });
    }

    const sid = parsed.data.sessionId;

    const s = await prisma.session.findUnique({
      where: { id: sid },
      select: { id: true, userId: true, revokedAt: true, deviceId: true },
    });

    if (!s || s.userId !== userId) {
      try {
        await req.audit?.({
          action: AuditAction.AUTH_LOGOUT,
          status: AuditStatus.FAILURE,
          severity: AuditSeverity.LOW,
          resource: { type: 'user', id: String(userId), targetUserId: userId },
          meta: { reason: 'session_not_found', sid },
        });
      } catch {}
      return res.status(404).json({ message: 'Session not found' });
    }

    if (s.revokedAt) {
      try {
        await req.audit?.({
          action: AuditAction.AUTH_LOGOUT,
          status: AuditStatus.SUCCESS,
          severity: AuditSeverity.LOW,
          resource: { type: 'user', id: String(userId), targetUserId: userId },
          meta: { sid, note: 'already_revoked' },
        });
      } catch {}
      return res.json({ ok: true, revoked: 0 });
    }

    await prisma.session.update({
      where: { id: s.id },
      data: { revokedAt: new Date() },
    });

    try {
      await req.audit?.({
        action: AuditAction.AUTH_LOGOUT,
        status: AuditStatus.SUCCESS,
        severity: AuditSeverity.LOW,
        resource: { type: 'user', id: String(userId), targetUserId: userId },
        meta: { sid, deviceId: s.deviceId ?? null },
      });
    } catch {}

    res.json({ ok: true, revoked: 1 });
  } catch (err) {
    try {
      await req.audit?.({
        action: AuditAction.AUTH_LOGOUT,
        status: AuditStatus.FAILURE,
        severity: AuditSeverity.MEDIUM,
        resource: { type: 'user', id: String(req.user?.id ?? ''), targetUserId: Number(req.user?.id) || null },
        meta: { reason: 'exception' },
      });
    } catch {}
    res.status(500).json({ message: 'Server error' });
  }
});

export default router;
