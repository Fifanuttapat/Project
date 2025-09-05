// backend/src/auth/routes.js
import express from 'express';
import bcrypt from 'bcryptjs';
import { z, ZodError } from 'zod';
import dayjs from 'dayjs';
import { randomUUID } from 'crypto';
import { notifyReuse } from '../security/alerts.js';
import logger from '../logger.js';
import { prisma } from '../prisma.js';
import { requireAuth } from './middleware.js';
import { AuditAction, AuditStatus, AuditSeverity } from '@prisma/client';
import { auditQueue } from '../audit/queue.js';

import {
  signAccessToken,
  signRefreshToken,
  verifyRefreshToken,
} from './jwt.js';

import {
  logLoginSuccess,
  logLoginFail,
  logRefreshSuccess,
  logRefreshReuse,
  logRefreshDeviceMismatch,
  logLogout,
} from '../audit/hooks.js';

import emailVerifyRouter from './emailVerify.routes.js';

const router = express.Router();

const SESSION_TTL_DAYS = Number(process.env.SESSION_TTL_DAYS || 7);

const registerSchema = z.object({
  email: z.string().email(),
  password: z.string().min(8),
  name: z.string().trim().min(1).optional(),
});
const loginSchema = z.object({
  email: z.string().email(),
  password: z.string().min(1),
});

function zodReply(res, err) {
  if (err instanceof ZodError) {
    return res.status(400).json({ message: 'Bad request', issues: err.issues });
  }
  return null;
}

router.post('/register', async (req, res) => {
  try {
    const body = registerSchema.parse(req.body);

    const email = body.email.toLowerCase();
    const exists = await prisma.user.findUnique({
      where: { email },
      select: { id: true },
    });
    if (exists) {
      logger.warn({ event: 'register.exists', email, ip: req.ip }, 'email already exists');
      return res.status(409).json({ message: 'Email already exists' });
    }

    const passwordHash = await bcrypt.hash(body.password, 12);
    const user = await prisma.user.create({
      data: { email, passwordHash, name: body.name || null },
      select: { id: true, email: true, name: true, createdAt: true },
    });

    logger.info({ event: 'register.success', userId: user.id, email, ip: req.ip }, 'user registered');
    return res.status(201).json({ user });
  } catch (err) {
    if (zodReply(res, err)) return;
    logger.error({ event: 'register.error', err, ip: req.ip }, 'register error');
    return res.status(500).json({ message: 'Server error' });
  }
});

router.post('/login', async (req, res) => {
  const parsed = loginSchema.safeParse(req.body);
  if (!parsed.success) {
    try { await logLoginFail(req, req.body?.email, 'Bad request'); } catch {}
    try {
      await req.audit?.({
        action: AuditAction.AUTH_LOGIN,
        status: AuditStatus.FAILURE,
        severity: AuditSeverity.LOW,
        resource: { type: 'user', id: String(req.body?.email || '') },
        meta: { reason: 'bad_request' },
      });
    } catch {}
    return res.status(400).json({ message: 'Bad request', issues: parsed.error.issues });
  }

  const { email, password } = parsed.data;
  const emailLower = email.toLowerCase();

  try {
    const user = await prisma.user.findUnique({
      where: { email: emailLower },
      select: { id: true, email: true, passwordHash: true, emailVerifiedAt: true, mfaEnabledAt: true },
    });
    if (!user || !user.passwordHash) {
      logger.warn({ event: 'login.failed', email: emailLower, reason: 'not_found', ip: req.ip }, 'login failed');
      try { await logLoginFail(req, emailLower, 'Invalid credentials'); } catch {}
      try {
        await req.audit?.({
          action: AuditAction.AUTH_LOGIN,
          status: AuditStatus.FAILURE,
          severity: AuditSeverity.LOW,
          resource: { type: 'user', id: emailLower },
          meta: { reason: 'not_found' },
        });
      } catch {}
      return res.status(401).json({ message: 'Invalid credentials' });
    }

    let ok = false;
    try {
      ok = await bcrypt.compare(password, user.passwordHash);
    } catch (_) {
      ok = false;
    }
    if (!ok) {
      logger.warn({ event: 'login.failed', email: emailLower, reason: 'wrong_password', ip: req.ip }, 'login failed');
      try { await logLoginFail(req, emailLower, 'Invalid credentials'); } catch {}
      try {
        await req.audit?.({
          action: AuditAction.AUTH_LOGIN,
          status: AuditStatus.FAILURE,
          severity: AuditSeverity.LOW,
          resource: { type: 'user', id: String(user.id), targetUserId: user.id },
          meta: { reason: 'wrong_password' },
        });
      } catch {}
      return res.status(401).json({ message: 'Invalid credentials' });
    }

    const deviceId = req.get('x-device-id') || 'unknown';

    if (user.mfaEnabledAt) {
      const ttlSec = Number(process.env.MFA_CHALLENGE_TTL_SEC ?? 300);
      const challenge = await prisma.mfaChallenge.create({
        data: {
          userId: user.id,
          purpose: 'LOGIN',
          deviceId,
          ip: req.ip,
          expiresAt: new Date(Date.now() + ttlSec * 1000),
        },
        select: { id: true, expiresAt: true },
      });
      logger.info({ event: 'login.mfa_required', userId: user.id, ip: req.ip }, 'mfa required');
      try {
        await req.audit?.({
          action: AuditAction.AUTH_LOGIN,
          status: AuditStatus.DENY,
          severity: AuditSeverity.MEDIUM,
          resource: { type: 'user', id: String(user.id), targetUserId: user.id },
          meta: { mfaRequired: true, challengeId: challenge.id },
        });
      } catch {}
      return res.json({ mfaRequired: true, mfaToken: challenge.id, expiresAt: challenge.expiresAt });
    }

    const rtJti = randomUUID();

    const session = await prisma.session.create({
      data: {
        userId: user.id,
        deviceId,
        rtJti,
        userAgent: req.headers['user-agent'] || null,
        ip: req.ip || null,
        expiresAt: dayjs().add(SESSION_TTL_DAYS, 'day').toDate(),
        refreshTokenHash: 'pending',
      },
      select: { id: true, userId: true, deviceId: true, expiresAt: true },
    });

    const emailVerified = !!user.emailVerifiedAt;

    const accessToken = signAccessToken({
      sub: user.id,
      email: user.email,
      sid: session.id,
      email_verified: emailVerified,
    });
    const refreshToken = signRefreshToken({ sub: user.id, email: user.email, sid: session.id, rtJti });

    const refreshTokenHash = await bcrypt.hash(refreshToken, 12);
    await prisma.session.update({
      where: { id: session.id },
      data: { refreshTokenHash },
    });

    logger.info({ event: 'login.success', userId: user.id, sessionId: session.id, ip: req.ip }, 'login ok');
    try { await logLoginSuccess(req, user, session); } catch {}
    try {
      await req.audit?.({
        action: AuditAction.AUTH_LOGIN,
        status: AuditStatus.SUCCESS,
        severity: AuditSeverity.MEDIUM,
        resource: { type: 'user', id: String(user.id), targetUserId: user.id },
        meta: { method: 'password', sid: session.id, deviceId },
      });
    } catch {}

    try {
      await auditQueue.add('write', {
        action: 'AUTH_LOGIN',
        actorType: 'USER',
        status: 'SUCCESS',
        severity: 'MEDIUM',
        actorUserId: user.id,
        sessionId: String(session?.id || ''),
        resourceType: 'user',
        resourceId: String(user.id),
        ip: req.ip,
        ua: req.get('user-agent'),
      });
    } catch (err) {
      req.log?.warn?.({ err }, 'audit enqueue failed');
    }

    return res.json({ accessToken, refreshToken, emailVerified });
  } catch (err) {
    logger.error({ event: 'login.error', err, ip: req.ip }, 'login error');
    try { await logLoginFail(req, emailLower, 'exception'); } catch {}
    try {
      await req.audit?.({
        action: AuditAction.AUTH_LOGIN,
        status: AuditStatus.FAILURE,
        severity: AuditSeverity.MEDIUM,
        resource: { type: 'user', id: emailLower },
        meta: { reason: 'exception' },
      });
    } catch {}
    return res.status(500).json({ message: 'Server error' });
  }
});

router.post('/refresh', async (req, res) => {
  try {
    const { refreshToken } = req.body || {};
    if (!refreshToken) return res.status(400).json({ message: 'refreshToken required' });

    let payload;
    try {
      payload = verifyRefreshToken(refreshToken);
    } catch {
      logger.warn({ event: 'refresh.failed', reason: 'invalid_token', ip: req.ip }, 'refresh failed');
      try {
        await req.audit?.({
          action: AuditAction.AUTH_REFRESH,
          status: AuditStatus.FAILURE,
          severity: AuditSeverity.LOW,
          meta: { reason: 'invalid_token' },
        });
      } catch {}
      return res.status(401).json({ message: 'Invalid refresh token' });
    }

    const sessionId = Number(payload.sid ?? 0);
    const session = await prisma.session.findUnique({
      where: { id: sessionId },
      select: {
        id: true, userId: true, deviceId: true,
        refreshTokenHash: true, rtJti: true,
        revokedAt: true, expiresAt: true,
        user: { select: { email: true, emailVerifiedAt: true } },
      },
    });

    const subAsNumber = Number(payload.sub);
    if (!session || !Number.isFinite(subAsNumber) || session.userId !== subAsNumber) {
      logger.warn({ event: 'refresh.failed', reason: 'session_not_found', sid: payload.sid, sub: payload.sub, ip: req.ip }, 'refresh failed');
      try {
        await req.audit?.({
          action: AuditAction.AUTH_REFRESH,
          status: AuditStatus.FAILURE,
          severity: AuditSeverity.MEDIUM,
          resource: { type: 'user', id: String(payload.sub || '') },
          meta: { reason: 'session_not_found', sid: payload.sid },
        });
      } catch {}
      return res.status(401).json({ message: 'Session not found' });
    }

    if (session.revokedAt) {
      try {
        await req.audit?.({
          action: AuditAction.AUTH_REFRESH,
          status: AuditStatus.FAILURE,
          severity: AuditSeverity.LOW,
          resource: { type: 'user', id: String(session.userId), targetUserId: session.userId },
          meta: { reason: 'revoked' },
        });
      } catch {}
      return res.status(401).json({ message: 'Session revoked' });
    }
    if (dayjs(session.expiresAt).isBefore(dayjs())) {
      try {
        await req.audit?.({
          action: AuditAction.AUTH_REFRESH,
          status: AuditStatus.FAILURE,
          severity: AuditSeverity.LOW,
          resource: { type: 'user', id: String(session.userId), targetUserId: session.userId },
          meta: { reason: 'expired' },
        });
      } catch {}
      return res.status(401).json({ message: 'Session expired' });
    }

    const deviceIdHdr = req.get('x-device-id');
    if (deviceIdHdr && session.deviceId && deviceIdHdr !== session.deviceId) {
      try { await logRefreshDeviceMismatch(req, session?.id, session?.deviceId); } catch {}
      try {
        await req.audit?.({
          action: AuditAction.AUTH_REFRESH,
          status: AuditStatus.FAILURE,
          severity: AuditSeverity.MEDIUM,
          resource: { type: 'user', id: String(session.userId), targetUserId: session.userId },
          meta: { reason: 'device_mismatch', expect: session.deviceId, got: deviceIdHdr },
        });
      } catch {}
      return res.status(401).json({ message: 'Device mismatch' });
    }

    const jtiOk  = Boolean(payload.rtJti) && payload.rtJti === session.rtJti;
    const hashOk = session.refreshTokenHash
      ? await bcrypt.compare(refreshToken, session.refreshTokenHash)
      : false;

    if (!jtiOk || !hashOk) {
      await prisma.session.update({
        where: { id: session.id },
        data: { revokedAt: new Date(), compromised: true },
      });

      try {
        await notifyReuse({
          userId: session.userId,
          sessionId: session.id,
          deviceId: session.deviceId || null,
          ip: req.ip || null,
          userAgent: req.headers['user-agent'] || null,
          reason: !jtiOk ? 'rtJti_mismatch' : 'hash_mismatch',
          when: new Date().toISOString(),
        });
      } catch (e) {
        logger.warn({ event: 'alert.notify_reuse_failed', err: e?.message }, 'notify reuse failed');
      }

      try {
        await prisma.user.update({
          where: { id: session.userId },
          data: { tokenVersion: { increment: 1 } },
        });
      } catch (_) {}

      try { await logRefreshReuse(req, session.id, { jti: payload.rtJti }); } catch {}
      try {
        await req.audit?.({
          action: AuditAction.AUTH_REFRESH,
          status: AuditStatus.FAILURE,
          severity: AuditSeverity.HIGH,
          resource: { type: 'user', id: String(session.userId), targetUserId: session.userId },
          meta: { reason: !jtiOk ? 'rtJti_mismatch' : 'hash_mismatch', sid: session.id },
        });
      } catch {}
      logger.warn({ event: 'refresh.reuse_detected', userId: session.userId, sid: session.id, ip: req.ip }, 'reuse detected');
      return res.status(401).json({ message: 'Refresh token reuse detected' });
    }

    const nextRtJti = randomUUID();
    const emailVerified = !!session.user?.emailVerifiedAt;

    const nextAccess = signAccessToken({
      sub: session.userId,
      sid: session.id,
      email: session.user?.email,
      email_verified: emailVerified,
    });
    const nextRefresh = signRefreshToken({ sub: session.userId, sid: session.id, rtJti: nextRtJti });

    const nextExpires = dayjs().add(SESSION_TTL_DAYS, 'day').toDate();
    const newHash = await bcrypt.hash(nextRefresh, 12);

    await prisma.session.update({
      where: { id: session.id },
      data: {
        refreshTokenHash: newHash,
        rtJti: nextRtJti,
        rotatedAt: new Date(),
        expiresAt: nextExpires,
        ...(deviceIdHdr ? { deviceId: deviceIdHdr } : {}),
      },
    });

    const nextSession = await prisma.session.findUnique({
      where: { id: session.id },
      select: { id: true, userId: true, deviceId: true, rotatedAt: true, expiresAt: true },
    });

    logger.info({ event: 'refresh.success', userId: session.userId, sid: session.id, ip: req.ip }, 'refresh ok');
    try { await logRefreshSuccess(req, nextSession); } catch {}
    try {
      await req.audit?.({
        action: AuditAction.AUTH_REFRESH,
        status: AuditStatus.SUCCESS,
        severity: AuditSeverity.LOW,
        resource: { type: 'user', id: String(session.userId), targetUserId: session.userId },
        meta: { sid: session.id, rotated: true },
      });
    } catch {}
    return res.json({ accessToken: nextAccess, refreshToken: nextRefresh, emailVerified });
  } catch (err) {
    logger.error({ event: 'refresh.error', err, ip: req.ip }, 'refresh error');
    try {
      await req.audit?.({
        action: AuditAction.AUTH_REFRESH,
        status: AuditStatus.FAILURE,
        severity: AuditSeverity.MEDIUM,
        meta: { reason: 'exception' },
      });
    } catch {}
    return res.status(500).json({ message: 'Server error' });
  }
});

router.post('/logout', async (req, res) => {
  try {
    const { refreshToken } = req.body || {};
    if (!refreshToken) return res.status(400).json({ message: 'refreshToken required' });

    let payload;
    try {
      payload = verifyRefreshToken(refreshToken);
    } catch {
      try {
        await req.audit?.({
          action: AuditAction.AUTH_LOGOUT,
          status: AuditStatus.FAILURE,
          severity: AuditSeverity.LOW,
          meta: { reason: 'invalid_refresh_token' },
        });
      } catch {}
      return res.status(401).json({ message: 'Invalid refresh token' });
    }

    const sessionId = Number(payload.sid ?? 0);
    if (!Number.isFinite(sessionId) || !payload.rtJti) {
      try {
        await req.audit?.({
          action: AuditAction.AUTH_LOGOUT,
          status: AuditStatus.FAILURE,
          severity: AuditSeverity.LOW,
          meta: { reason: 'invalid_sid_or_jti' },
        });
      } catch {}
      return res.status(401).json({ message: 'Invalid session id or jti' });
    }

    const session = await prisma.session.findUnique({
      where: { id: sessionId },
      select: {
        id: true,
        userId: true,
        rtJti: true,
        refreshTokenHash: true,
        revokedAt: true,
        expiresAt: true,
      },
    });

    if (!session) {
      try {
        await req.audit?.({
          action: AuditAction.AUTH_LOGOUT,
          status: AuditStatus.SUCCESS,
          severity: AuditSeverity.LOW,
          meta: { sid: sessionId, note: 'session_absent' },
        });
      } catch {}
      return res.json({ ok: true, revoked: 0 });
    }
    if (session.revokedAt || dayjs(session.expiresAt).isBefore(dayjs())) {
      try {
        await req.audit?.({
          action: AuditAction.AUTH_LOGOUT,
          status: AuditStatus.SUCCESS,
          severity: AuditSeverity.LOW,
          resource: { type: 'user', id: String(session.userId), targetUserId: session.userId },
          meta: { sid: session.id, note: 'already_revoked_or_expired' },
        });
      } catch {}
      return res.json({ ok: true, revoked: 0 });
    }

    const jtiMatch = payload.rtJti === session.rtJti;

    let hashMatch = false;
    if (session.refreshTokenHash) {
      try {
        hashMatch = await bcrypt.compare(refreshToken, session.refreshTokenHash);
      } catch (_) {}
    }

    if (!jtiMatch && !hashMatch) {
      try {
        await req.audit?.({
          action: AuditAction.AUTH_LOGOUT,
          status: AuditStatus.FAILURE,
          severity: AuditSeverity.LOW,
          resource: { type: 'user', id: String(session.userId), targetUserId: session.userId },
          meta: { sid: session.id, reason: 'token_mismatch' },
        });
      } catch {}
      return res.status(401).json({ ok: false, revoked: 0, message: 'Token does not match this session' });
    }

    await prisma.session.update({
      where: { id: session.id },
      data: { revokedAt: new Date() },
    });

    logger.info({ event: 'logout', revoked: 1, sid: session.id, ip: req.ip }, 'logout done');
    try { await logLogout(req, session?.id); } catch {}
    try {
      await req.audit?.({
        action: AuditAction.AUTH_LOGOUT,
        status: AuditStatus.SUCCESS,
        severity: AuditSeverity.LOW,
        resource: { type: 'user', id: String(session.userId), targetUserId: session.userId },
        meta: { sid: session.id },
      });
    } catch {}
    return res.json({ ok: true, revoked: 1 });
  } catch (err) {
    logger.error({ event: 'logout.error', err, ip: req.ip }, 'logout error');
    try {
      await req.audit?.({
        action: AuditAction.AUTH_LOGOUT,
        status: AuditStatus.FAILURE,
        severity: AuditSeverity.MEDIUM,
        meta: { reason: 'exception' },
      });
    } catch {}
    return res.status(500).json({ message: 'Server error' });
  }
});

router.get('/me', requireAuth, async (req, res) => {
  try {
    const userId = Number(req.user?.id);
    if (!Number.isFinite(userId)) return res.status(401).json({ message: 'Unauthorized' });

    const user = await prisma.user.findUnique({
      where: { id: userId },
      select: { id: true, email: true, name: true, createdAt: true, emailVerifiedAt: true },
    });
    if (!user) return res.status(404).json({ message: 'User not found' });

    const emailVerified = !!user.emailVerifiedAt;
    return res.json({ user, emailVerified });
  } catch (err) {
    logger.error({ event: 'me.error', err, ip: req.ip }, 'me error');
    return res.status(500).json({ message: 'Server error' });
  }
});

router.use('/email/verify', emailVerifyRouter);

export default router;
