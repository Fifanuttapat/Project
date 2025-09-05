// src/auth/login.route.js (ตัวอย่างย่อ)
import { prisma } from '../prisma.js';
import bcrypt from 'bcryptjs';

export async function loginHandler(req, res) {
  const { email, password } = req.body;
  const deviceId = req.headers['x-device-id'];
  if (!deviceId) return res.status(400).json({ message: 'X-Device-Id required' });

  const user = await prisma.user.findUnique({ where: { email } });
  if (!user) return res.status(401).json({ message: 'Invalid credentials' });

  const ok = await bcrypt.compare(password, user.passwordHash);
  if (!ok) return res.status(401).json({ message: 'Invalid credentials' });

  if (user.mfaEnabledAt) {
    const expiresAt = new Date(Date.now() + 5 * 60 * 1000);
    const challenge = await prisma.mfaChallenge.create({
      data: {
        userId: user.id,
        purpose: 'LOGIN',
        deviceId: deviceId,
        ip: req.ip,
        expiresAt,
      },
    });
    return res.json({ mfaRequired: true, mfaToken: challenge.id, expiresAt });
  }

  // ไม่มี MFA → ออก token ปกติ
  const { issueTokensForLogin } = await import('./tokens.util.js');
  const tokens = await issueTokensForLogin({ user, deviceId, ip: req.ip });
  return res.json(tokens);
}
