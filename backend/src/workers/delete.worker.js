// backend/src/workers/delete.worker.js
import { Worker } from 'bullmq';
import IORedis from 'ioredis';
import { prisma } from '../prisma.js';

const REDIS_URL = process.env.REDIS_URL || 'redis://127.0.0.1:6379';
const PREFIX = process.env.QUEUE_PREFIX || 'petmatch';
const QUEUE_DELETE = process.env.QUEUE_DELETE_NAME || 'privacy.delete';

const connection = new IORedis(REDIS_URL, {
  maxRetriesPerRequest: null,
  enableReadyCheck: false,
});

export const deleteWorker = new Worker(
  QUEUE_DELETE,
  async (job) => {
    const { userId } = job.data;

    try {
      await prisma.session.updateMany({
        where: { userId },
        data: { revokedAt: new Date() },
      });

      await prisma.$transaction([
        prisma.mediaAsset.deleteMany({ where: { userId } }),
        prisma.pet.deleteMany({ where: { userId } }),
        prisma.userSettings.deleteMany({ where: { userId } }),
        prisma.mfaBackupCode.deleteMany({ where: { userId } }),
        prisma.mfaChallenge.deleteMany({ where: { userId } }),
        prisma.mfaTotpSecret.deleteMany({ where: { userId } }),
        prisma.passwordResetToken.deleteMany({ where: { userId } }),
        prisma.emailVerificationToken.deleteMany({ where: { userId } }),
        prisma.accountDeletionToken.deleteMany({ where: { userId } }),
        prisma.auditLog.deleteMany({ where: { userId } }),
        prisma.session.deleteMany({ where: { userId } }),
      ]);

      await prisma.user.update({
        where: { id: userId },
        data: {
          deletedAt: new Date(),
          deletionScheduledAt: null,
          email: `deleted+${userId}@example.com`,
          name: null,
          passwordHash: '!',
          status: 'DELETED',
          tokenVersion: { increment: 1 },
        },
      });

      await prisma.accountDeletion.update({
        where: { userId },
        data: { status: 'COMPLETED', graceEndsAt: null, confirmedAt: new Date() },
      });
    } catch (err) {
      try {
        await prisma.accountDeletion.update({
          where: { userId },
          data: { status: 'REQUESTED' },
        });
      } catch {}
      console.error('delete.worker failed', err);
    }
  },
  { connection, prefix: PREFIX }
);
