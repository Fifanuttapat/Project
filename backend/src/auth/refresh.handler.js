// src/auth/refresh.handler.js
import jwt from 'jsonwebtoken';
import bcrypt from 'bcrypt';
import { randomUUID } from 'crypto';
import dayjs from 'dayjs';
import { prisma } from '../prisma.js';

// ===== Env (รองรับหลายชื่อแปร) =====
const ACCESS_TTL   = process.env.ACCESS_TOKEN_TTL  || process.env.ACCESS_TTL  || '15m';
const REFRESH_TTL  = process.env.REFRESH_TOKEN_TTL || process.env.REFRESH_TTL || '30d';
const ACCESS_SECRET  = process.env.ACCESS_TOKEN_SECRET  || process.env.JWT_ACCESS_SECRET;
const REFRESH_SECRET = process.env.REFRESH_TOKEN_SECRET || process.env.JWT_REFRESH_SECRET;

function ensureSecrets() {
  if (!ACCESS_SECRET || !REFRESH_SECRET) {
    throw new Error('Missing ACCESS/REFRESH secrets in .env');
  }
}

// ===== helpers: sign tokens =====
function signAccessToken(userId, sessionId) {
  ensureSecrets();
  return jwt.sign(
    { sub: String(userId), sid: String(sessionId) },
    ACCESS_SECRET,
    { expiresIn: ACCESS_TTL }
  );
}
function signRefreshToken(userId, sessionId, rtJti) {
  ensureSecrets();
  return jwt.sign(
    { sub: String(userId), sid: String(sessionId), rtJti },
    REFRESH_SECRET,
    { expiresIn: REFRESH_TTL }
  );
}

// ===== main handler =====
export async function refreshHandler(req, res) {
  try {
    const refreshToken = req.body?.refreshToken;
    const deviceIdHdr  = req.get('x-device-id') || null;
    if (!refreshToken) return res.status(400).json({ message: 'Missing refreshToken' });

    // 1) verify refresh JWT
    let payload;
    try {
      payload = jwt.verify(refreshToken, REFRESH_SECRET); // { sub, sid, rtJti, iat, exp }
    } catch {
      return res.status(401).json({ message: 'Invalid refresh token' });
    }
    if (!payload?.sub || !payload?.sid || !payload?.rtJti) {
      return res.status(401).json({ message: 'Malformed refresh token' });
    }

    // 2) หา session จาก sid (+ เทียบ userId เป็น number)
    const sessionId = Number(payload.sid);
    const userIdFromToken = Number(payload.sub);
    if (!Number.isFinite(sessionId) || !Number.isFinite(userIdFromToken)) {
      return res.status(401).json({ message: 'Invalid token subject/session' });
    }

    const session = await prisma.session.findUnique({
      where: { id: sessionId },
      select: {
        id: true,
        userId: true,
        deviceId: true,
        refreshHash: true,
        rtJti: true,
        revokedAt: true,
        expiresAt: true,
      },
    });

    if (!session || session.userId !== userIdFromToken) {
      return res.status(401).json({ message: 'Session not found' });
    }
    if (session.revokedAt) return res.status(401).json({ message: 'Session revoked' });
    if (dayjs(session.expiresAt).isBefore(dayjs())) {
      return res.status(401).json({ message: 'Session expired' });
    }

    // 3) Device binding
    // - ถ้า session มี deviceId แล้ว: ต้องตรงกับ header
    // - ถ้ายังไม่มี และมี header: bind ตอนนี้เลย
    if (deviceIdHdr && session.deviceId && deviceIdHdr !== session.deviceId) {
      return res.status(401).json({ message: 'Device mismatch' });
    }
    if (!session.deviceId && deviceIdHdr) {
      await prisma.session.update({
        where: { id: session.id },
        data: { deviceId: deviceIdHdr },
      });
    }

    // 4) Reuse detection: rtJti + hash ต้องตรงกัน
    const jtiOk  = Boolean(payload.rtJti) && payload.rtJti === session.rtJti;
    let hashOk   = false;
    if (session.refreshHash) {
      try {
        hashOk = await bcrypt.compare(refreshToken, session.refreshHash);
      } catch {
        hashOk = false;
      }
    }
    if (!jtiOk || !hashOk) {
      // revoke session
      await prisma.session.update({
        where: { id: session.id },
        data: { revokedAt: new Date() },
      });

      // (ออปชัน) bump tokenVersion ถ้ามี เพื่อ kill access token ทั้งหมด
      try {
        await prisma.user.update({
          where: { id: session.userId },
          data: { tokenVersion: { increment: 1 } },
        });
      } catch {
        // ไม่มี field tokenVersion ก็ข้าม
      }

      return res.status(401).json({ message: 'Refresh token reuse detected' });
    }

    // 5) Rotation: ออกคู่ใหม่ + อัปเดต session
    const nextRtJti   = randomUUID();
    const nextAccess  = signAccessToken(session.userId, session.id);
    const nextRefresh = signRefreshToken(session.userId, session.id, nextRtJti);

    // คำนวณอายุ session ใหม่จาก REFRESH_TTL
    const now = dayjs();
    let nextExpires = now.add(30, 'day'); // default 30 วัน
    const m = String(REFRESH_TTL).match(/^(\d+)([dhm])$/i);
    if (m) {
      const n = Number(m[1]);
      const u = m[2].toLowerCase();
      nextExpires = now.add(n, u === 'd' ? 'day' : u === 'h' ? 'hour' : 'minute');
    }

    const newHash = await bcrypt.hash(nextRefresh, 12);
    await prisma.session.update({
      where: { id: session.id },
      data: {
        refreshHash: newHash,
        rtJti: nextRtJti,
        rotatedAt: new Date(),
        expiresAt: nextExpires.toDate(),
        ...(deviceIdHdr ? { deviceId: deviceIdHdr } : {}),
      },
    });

    return res.json({ accessToken: nextAccess, refreshToken: nextRefresh });
  } catch {
    return res.status(500).json({ message: 'Server error' });
  }
}
