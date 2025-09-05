import cron from 'node-cron';
import { prisma } from '../prisma.js';
import { deleteObject } from '../utils/storage.js';
import { enqueueDeleteNow } from '../queues/privacy.queue.js';

export function startPrivacyCleanup(logger = console) {
  const spec = process.env.PRIVACY_CLEANUP_CRON || '*/10 * * * *';
  let running = false;

  const task = cron.schedule(spec, async () => {
    if (running) return;
    running = true;
    try {
      const now = new Date();

      if (
        !prisma?.dataExportRequest?.findMany ||
        !prisma?.dataExportRequest?.update ||
        !prisma?.accountDeletion?.findMany
      ) {
        logger?.warn?.('privacy.cleanup: prisma models missing; skip tick');
        running = false;
        return;
      }

      const expired = await prisma.dataExportRequest.findMany({
        where: { status: 'READY', expiresAt: { lt: now } }
      });
      for (const row of expired) {
        try {
          if (row.storageKey) await deleteObject(row.storageKey).catch(() => {});
          await prisma.dataExportRequest.update({
            where: { id: row.id },
            data: { status: 'EXPIRED', tokenHash: null }
          });
        } catch {}
      }

      const due = await prisma.accountDeletion.findMany({
        where: { status: 'SCHEDULED', graceEndsAt: { lt: now } },
        select: { userId: true }
      });
      for (const d of due) {
        try {
          await enqueueDeleteNow({ userId: d.userId });
        } catch {}
      }

      logger?.info?.({ expired: expired.length, scheduledDeletes: due.length }, 'privacy.cleanup');
    } catch (err) {
      logger?.warn?.({ err }, 'privacy.cleanup.error');
    } finally {
      running = false;
    }
  });

  task.start();
  return () => task.stop();
}

export default startPrivacyCleanup;
