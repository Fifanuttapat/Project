// src/auth/requireAuth.js
import jwt from 'jsonwebtoken';

export function requireAuth(req, res, next) {
  try {
    const auth = req.headers.authorization || '';
    const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : null;
    if (!token) return res.status(401).json({ message: 'Missing Bearer token' });

    const payload = jwt.verify(token, process.env.JWT_ACCESS_SECRET);
    // payload ที่คุณเซ็นควรมี { sub: userId, role, deviceId? }
    const user = {
      id: Number(payload.sub),
      role: payload.role,
      deviceId: payload.deviceId ?? null,
    };

    // ถ้าคุณต้องการ binding กับ header X-Device-Id
    const headerDeviceId = req.header('x-device-id');
    if (headerDeviceId && user.deviceId && headerDeviceId !== user.deviceId) {
      return res.status(401).json({ message: 'Invalid device binding' });
    }

    // แนบ user ลง req
    req.user = user;
    next();
  } catch (err) {
    // หมดอายุ / ลายเซ็นไม่ถูกต้อง
    if (err?.name === 'TokenExpiredError') {
      return res.status(401).json({ message: 'Access token expired' });
    }
    return res.status(401).json({ message: 'Invalid token' });
  }
}
