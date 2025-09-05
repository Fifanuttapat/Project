// backend/src/users/sessions.service.js
import { prisma } from '../prisma.js';

export async function revokeAllSessionsForUser(userId) {
  const now = new Date();
  await prisma.session.updateMany({
    where: { userId, revokedAt: null, expiresAt: { gt: now } },
    data: { revokedAt: now },
  });
}

export async function revokeSessionById(sessionId) {
  await prisma.session.updateMany({
    where: { id: sessionId, revokedAt: null },
    data: { revokedAt: new Date() },
  });
}
