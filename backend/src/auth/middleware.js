// backend/src/auth/middleware.js
import { prisma } from '../prisma.js';
import { verifyAccessToken } from './jwt.js';

/**
 * Require Access Token (JWT Bearer)
 * - ดึง token จาก Authorization header
 * - verify แล้วแมป payload.sub -> req.user.id (number)
 * - โหลดข้อมูล user จาก DB เพื่อให้ได้ role/status/emailVerified จริง
 * - แนบ role/email/deviceId/sid ลง req.user
 * - ถ้า header X-Device-Id ไม่ตรงกับ deviceId ใน token (ถ้ามีใน payload) => 401
 */
export async function requireAuth(req, res, next) {
  const auth = req.headers.authorization || '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : null;

  if (!token) {
    return res.status(401).json({ message: 'Missing access token' });
  }

  try {
    const payload = verifyAccessToken(token);

    const rawId = payload?.sub ?? payload?.userId ?? payload?.id;
    const userId = Number(rawId);
    if (!Number.isFinite(userId)) {
      return res.status(401).json({ message: 'Invalid token (no user id)' });
    }

    // ตรวจ device binding (ถ้ามีทั้งคู่)
    const headerDeviceId = req.header('x-device-id');
    const payloadDeviceId = payload?.deviceId ?? payload?.devId ?? null;
    if (headerDeviceId && payloadDeviceId && headerDeviceId !== payloadDeviceId) {
      return res.status(401).json({ message: 'Invalid device binding' });
    }

    // โหลด user จาก DB เพื่อให้ role/status/emailVerified เป็นค่าจริงล่าสุด
    const user = await prisma.user.findUnique({
      where: { id: userId },
      select: {
        id: true,
        email: true,
        role: true,
        status: true,
        emailVerifiedAt: true,
      },
    });
    if (!user) {
      return res.status(401).json({ message: 'User not found' });
    }

    req.user = {
      id: user.id,
      role: user.role || 'OWNER',
      email: user.email || null,
      emailVerified: !!user.emailVerifiedAt,
      status: user.status,
      deviceId: payloadDeviceId,
      sid: payload?.sid ?? payload?.sessionId ?? null,
    };

    return next();
  } catch (e) {
    if (e?.name === 'TokenExpiredError') {
      return res.status(401).json({ message: 'Access token expired' });
    }
    return res.status(401).json({ message: 'Invalid or expired token' });
  }
}
