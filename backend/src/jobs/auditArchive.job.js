// src/jobs/auditArchive.job.js
import { prisma } from '../prisma.js';
import logger from '../logger.js';

async function lazyS3() {
  const { S3Client, PutObjectCommand } = await import('@aws-sdk/client-s3');
  const client = new S3Client({ region: process.env.AUDIT_ARCHIVE_REGION || 'ap-southeast-1', endpoint: process.env.S3_ENDPOINT || undefined, forcePathStyle: !!process.env.S3_ENDPOINT });
  return { client, PutObjectCommand };
}

export function startAuditArchiveJob() {
  const bucket = process.env.AUDIT_ARCHIVE_BUCKET;
  const prefix = process.env.AUDIT_ARCHIVE_PREFIX || 'audit-logs';
  if (!bucket) return () => {};

  const t = setInterval(async () => {
    try {
      const day = new Date(Date.now() - 2*24*60*60*1000);
      const start = new Date(Date.UTC(day.getUTCFullYear(), day.getUTCMonth(), day.getUTCDate(), 0,0,0));
      const end   = new Date(Date.UTC(day.getUTCFullYear(), day.getUTCMonth(), day.getUTCDate(), 23,59,59,999));
      const logs = await prisma.auditLog.findMany({ where: { createdAt: { gte: start, lte: end } }, orderBy: { id: 'asc' }});
      if (!logs.length) return;
      const body = Buffer.from(JSON.stringify(logs));
      const key = `${prefix}/${start.toISOString().slice(0,10)}.json`;
      const { client, PutObjectCommand } = await lazyS3();
      await client.send(new PutObjectCommand({ Bucket: bucket, Key: key, Body: body, ContentType: 'application/json' }));
      logger.info({ key, count: logs.length }, 'AUDIT_ARCHIVED');
    } catch (e) {
      logger.warn({ err: e?.stack || String(e) }, 'AUDIT_ARCHIVE_FAILED');
    }
  }, 60 * 60 * 1000);
  t.unref?.();
  return () => clearInterval(t);
}
