import { prisma } from '../prisma.js';

export function startEmailTokenCleanup(logger) {
  const INTERVAL_MS = 6 * 60 * 60 * 1000; // ทุก 6 ชม.
  const RETAIN_USED_DAYS = 7;

  const run = async () => {
    try {
      const now = new Date();
      const cutoff = new Date(now.getTime() - RETAIN_USED_DAYS * 24 * 60 * 60 * 1000);
      const { count } = await prisma.emailVerificationToken.deleteMany({
        where: {
          OR: [
            { expiresAt: { lt: now } },
            { usedAt: { lt: cutoff } },
          ],
        },
      });
      if (count) logger.info({ count }, 'email token cleanup');
    } catch (err) {
      logger.warn({ err }, 'email token cleanup failed');
    }
  };

  run(); // รันครั้งแรก
  const timer = setInterval(run, INTERVAL_MS);
  return () => clearInterval(timer);
}
