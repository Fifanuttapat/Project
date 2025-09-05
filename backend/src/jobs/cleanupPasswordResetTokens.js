// backend/src/jobs/cleanupPasswordResetTokens.js
import cron from 'node-cron';
import { prisma } from '../prisma.js';

export function startPasswordResetCleanup(logger) {
  const task = cron.schedule('*/10 * * * *', async () => {
    try {
      const now = new Date();
      const r = await prisma.passwordResetToken.deleteMany({
        where: { OR: [{ expiresAt: { lt: now } }, { usedAt: { not: null } }] },
      });
      if (r.count) logger.info({ count: r.count }, 'password reset tokens cleaned');
    } catch (err) {
      logger.warn({ err }, 'password reset cleanup failed');
    }
  }, { scheduled: true });
  task.start();
  return () => task.stop();
}
