// ESM
import { prisma } from '../prisma.js';

export async function requireVerified(req, res, next) {
  const userId = Number(req.user?.id);
  if (!Number.isFinite(userId)) {
    return res.status(401).json({ message: 'Unauthorized' });
  }
  const u = await prisma.user.findUnique({
    where: { id: userId },
    select: { emailVerifiedAt: true },
  });
  if (!u) return res.status(404).json({ message: 'User not found' });
  if (!u.emailVerifiedAt) {
    return res.status(403).json({ message: 'Email not verified', code: 'EMAIL_NOT_VERIFIED' });
  }
  next();
}
