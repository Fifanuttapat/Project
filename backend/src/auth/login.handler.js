// src/auth/login.handler.js
import bcrypt from 'bcrypt';
import dayjs from 'dayjs';
import { randomUUID } from 'crypto';
import jwt from 'jsonwebtoken';
import { prisma } from '../prisma.js';
import { writeAuditLog } from '../audit/producer.js';

const ACCESS_SECRET  = process.env.ACCESS_TOKEN_SECRET  || process.env.JWT_ACCESS_SECRET;
const REFRESH_SECRET = process.env.REFRESH_TOKEN_SECRET || process.env.JWT_REFRESH_SECRET;
const ACCESS_TTL     = process.env.ACCESS_TOKEN_TTL     || process.env.ACCESS_TTL     || '15m';
const REFRESH_TTL    = process.env.REFRESH_TOKEN_TTL    || process.env.REFRESH_TTL    || '30d';
const SESSION_TTL_DAYS = Number(process.env.SESSION_TTL_DAYS || 30);

function ensureSecrets() {
  if (!ACCESS_SECRET || !REFRESH_SECRET) {
    throw new Error('Missing ACCESS/REFRESH secrets in .env');
  }
}

function signAccessToken(userId, sessionId, email) {
  ensureSecrets();
  return jwt.sign(
    { sub: String(userId), sid: String(sessionId), email },
    ACCESS_SECRET,
    { expiresIn: ACCESS_TTL }
  );
}
function signRefreshToken(userId, sessionId, rtJti, email) {
  ensureSecrets();
  return jwt.sign(
    { sub: String(userId), sid: String(sessionId), rtJti, email },
    REFRESH_SECRET,
    { expiresIn: REFRESH_TTL }
  );
}

export async function loginHandler(req, res) {
  const ip = req.ip ?? null;
  const ua = req.headers['user-agent'] ?? null;

  try {
    const { email, password } = req.body || {};
    if (!email || !password) {
      try { await writeAuditLog({ action: 'auth.login', ip, ua, meta: { success: false, reason: 'bad_request' } }); } catch {}
      return res.status(400).json({ message: 'Bad request' });
    }

    const deviceId = req.get('x-device-id');
    if (!deviceId) {
      try { await writeAuditLog({ action: 'auth.login', ip, ua, meta: { success: false, reason: 'missing_device_id', email } }); } catch {}
      return res.status(400).json({ message: 'X-Device-Id required' });
    }

    const user = await prisma.user.findUnique({
      where: { email: String(email).toLowerCase() },
    });
    if (!user) {
      try { await writeAuditLog({ action: 'auth.login', ip, ua, meta: { success: false, reason: 'invalid_credentials', email } }); } catch {}
      return res.status(401).json({ message: 'Invalid credentials' });
    }

    const ok = await bcrypt.compare(String(password), user.passwordHash);
    if (!ok) {
      try { await writeAuditLog({ action: 'auth.login', ip, ua, meta: { success: false, reason: 'invalid_credentials', email } }); } catch {}
      return res.status(401).json({ message: 'Invalid credentials' });
    }

    const initial = await prisma.session.create({
      data: {
        userId: user.id,
        deviceId,
        rtJti: randomUUID(),
        userAgent: req.headers['user-agent'] || null,
        ip: req.ip || null,
        expiresAt: dayjs().add(SESSION_TTL_DAYS, 'day').toDate(),
        refreshTokenHash: 'pending',
      },
      select: { id: true, rtJti: true },
    });

    const accessToken  = signAccessToken(user.id, initial.id, user.email);
    const refreshToken = signRefreshToken(user.id, initial.id, initial.rtJti, user.email);

    const refreshTokenHash = await bcrypt.hash(refreshToken, 12);
    await prisma.session.update({
      where: { id: initial.id },
      data: { refreshTokenHash },
    });

    try { await writeAuditLog({ action: 'auth.login', actorUserId: user.id, ip, ua, meta: { success: true, deviceId } }); } catch {}

    return res.json({ accessToken, refreshToken });
  } catch (err) {
    try { await writeAuditLog({ action: 'auth.login', ip, ua, meta: { success: false, reason: 'server_error' } }); } catch {}
    return res.status(500).json({ message: 'Server error' });
  }
}
