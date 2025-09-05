// backend/src/workers/export.worker.js
import 'dotenv/config';
import { Worker } from 'bullmq';
import IORedis from 'ioredis';
import { prisma } from '../prisma.js';
import archiver from 'archiver';
import { uploadStream } from '../utils/storage.js';
import { createToken, sha256 } from '../utils/tokens.js';

const REDIS_URL = process.env.REDIS_URL || 'redis://127.0.0.1:6379';
const PREFIX = process.env.QUEUE_PREFIX || 'petmatch';
const QUEUE_EXPORT = process.env.QUEUE_EXPORT_NAME || 'privacy.export';

const connection = new IORedis(REDIS_URL, {
  maxRetriesPerRequest: null,
  enableReadyCheck: false,
});

async function collectUserData(userId) {
  const [user, pets, sessions, mediaAssets, settings, auditLogs] = await Promise.all([
    prisma.user.findUnique({
      where: { id: userId },
      select: {
        id: true,
        email: true,
        name: true,
        role: true,
        status: true,
        createdAt: true,
        updatedAt: true,
        deletedAt: true,
        deletionScheduledAt: true,
      },
    }),
    prisma.pet.findMany({ where: { userId } }),
    prisma.session.findMany({
      where: { userId },
      select: {
        id: true,
        deviceId: true,
        userAgent: true,
        ip: true,
        rotatedAt: true,
        expiresAt: true,
        revokedAt: true,
        createdAt: true,
        compromised: true,
      },
    }),
    prisma.mediaAsset.findMany({ where: { userId } }),
    prisma.userSettings.findUnique({ where: { userId } }),
    prisma.auditLog.findMany({
      where: {
        OR: [
          { actorUserId: userId },
          { targetUserId: userId },
          { AND: [{ resourceType: 'user' }, { resourceId: String(userId) }] },
        ],
      },
      orderBy: { createdAt: 'desc' },
      take: 1000,
    }),
  ]);

  return { user, pets, sessions, mediaAssets, settings, auditLogs };
}

export const exportWorker = new Worker(
  QUEUE_EXPORT,
  async (job) => {
    const { exportId, userId } = job.data;

    try {
      await prisma.dataExportRequest.update({
        where: { id: exportId },
        data: { status: 'PROCESSING' },
      });

      const data = await collectUserData(userId);

      const key = `${process.env.STORAGE_PREFIX ?? 'exports/'}uid-${userId}/${Date.now()}.zip`;
      const { stream, completedSize } = await uploadStream(key);

      const archive = archiver('zip', { zlib: { level: 9 } });
      archive.on('warning', () => {});
      archive.on('error', (err) => {
        throw err;
      });
      archive.pipe(stream);

      archive.append(JSON.stringify(data.user, null, 2), { name: 'user.json' });
      archive.append(JSON.stringify(data.pets, null, 2), { name: 'pets.json' });
      archive.append(JSON.stringify(data.sessions, null, 2), { name: 'sessions.json' });
      archive.append(JSON.stringify(data.mediaAssets, null, 2), { name: 'media-assets.json' });
      archive.append(JSON.stringify(data.settings, null, 2), { name: 'settings.json' });
      archive.append(JSON.stringify(data.auditLogs, null, 2), { name: 'audit-logs.json' });

      await archive.finalize();
      const sizeBytes = await completedSize;

      const token = createToken();
      const tokenHash = sha256(token);
      const ttlHours = Number(process.env.EXPORT_TTL_HOURS ?? 72);
      const expiresAt = new Date(Date.now() + ttlHours * 3600 * 1000);

      await prisma.dataExportRequest.update({
        where: { id: exportId },
        data: {
          status: 'READY',
          storageKey: key,
          sizeBytes,
          processedAt: new Date(),
          tokenHash,
          expiresAt,
        },
      });

      if (process.env.PRIVACY_DEBUG === '1') {
        console.log('[export-debug] download token:', token);
      }
    } catch (err) {
      const msg = (err && (err.message || String(err))).slice(0, 500);
      try {
        await prisma.dataExportRequest.update({
          where: { id: exportId },
          data: { status: 'FAILED', errorMessage: msg },
        });
      } catch {}
      console.error('export.worker failed', err);
    }
  },
  { connection, prefix: PREFIX }
);
