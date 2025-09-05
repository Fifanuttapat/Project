// backend/src/jobs/deleteExpiredAccounts.js
import { prisma } from '../prisma.js';
import { s3DeleteUserObjects } from '../storage/s3-delete.js';

export async function deleteExpiredAccounts(logger) {
  const dueUsers = await prisma.user.findMany({
    where: { status: 'PENDING_DELETE', deletionScheduledAt: { lte: new Date() } },
    select: { id: true },
  });

  for (const { id } of dueUsers) {
    try {
      const assets = await prisma.mediaAsset.findMany({
        where: { userId: id },
        select: { key: true },
      });
      if (assets.length) {
        await s3DeleteUserObjects(assets.map((a) => a.key));
        await prisma.mediaAsset.deleteMany({ where: { userId: id } });
      }

      await prisma.session.deleteMany({ where: { userId: id } });
      await prisma.accountDeletionToken.deleteMany({ where: { userId: id } });

      await prisma.$transaction(async (tx) => {
        const email = `deleted-${id}-${Date.now()}@example.invalid`;
        await tx.user.update({
          where: { id },
          data: {
            email,
            passwordHash: 'x',
            displayName: `Deleted User #${id}`,
            phone: null,
            status: 'DELETED',
            deletedAt: new Date(),
            deletionScheduledAt: null,
            deletionReason: null,
          },
        });
        await tx.auditLog.create({
          data: { userId: id, event: 'ACCOUNT_DELETED', meta: { mode: 'scheduled' } },
        });
      });

      logger?.info?.({ userId: id }, 'ACCOUNT_DELETED');
    } catch (err) {
      logger?.error?.({ err, userId: id }, 'deleteExpiredAccounts error');
    }
  }
}

export function startDeleteExpiredAccounts(logger) {
  const intervalMs = Number(process.env.DELETE_EXPIRED_ACCOUNTS_INTERVAL_MS ?? 60 * 60 * 1000);
  let timer;
  let running = false;

  const tick = async () => {
    if (running) return;
    running = true;
    try {
      await deleteExpiredAccounts(logger);
    } catch (e) {
      logger?.error?.({ e }, 'deleteExpiredAccounts tick error');
    } finally {
      running = false;
    }
  };

  timer = setInterval(tick, intervalMs);
  tick();

  return () => {
    if (timer) clearInterval(timer);
  };
}
