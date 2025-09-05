// src/audit/worker.js
import { Worker, QueueEvents } from 'bullmq';
import baseRedis from '../redis.js';
import { auditPrisma } from './prisma.audit.js';
import { createHash } from 'crypto';

const name = process.env.AUDIT_QUEUE_NAME || 'audit';
const prefix = process.env.QUEUE_PREFIX || undefined;
const concurrency = Number(process.env.AUDIT_WORKER_CONCURRENCY || 5);

// use shared ioredis client; bullmq will manage duplicates as needed
const connection = baseRedis.duplicate();

function sha256(input) {
  const h = createHash('sha256');
  h.update(typeof input === 'string' ? input : JSON.stringify(input));
  return h.digest('hex');
}

const worker = new Worker(
  name,
  async (job) => {
    if (job.name !== 'write') return;
    const p = job.data || {};

    const payload = {
      action: String(p.action || '').slice(0, 64),
      actorType: p.actorType === 'USER' ? 'USER' : 'SYSTEM', // NOT NULL
      // optional / mapped fields
      status: p.status || undefined,
      severity: p.severity || undefined,
      actorUserId: Number.isInteger(p.actorUserId) ? p.actorUserId : null,
      targetUserId: Number.isInteger(p.targetUserId) ? p.targetUserId : null,
      sessionId: p.sessionId ?? null,
      resourceType: p.resourceType ?? null,
      resourceId: p.resourceId ?? null,
      deviceId: p.deviceId ?? null,
      ip: p.ip ?? null,
      userAgent: p.ua ?? p.userAgent ?? null,
      reqId: p.reqId ?? null,
      message: p.message ?? null,
      meta: p.meta ?? undefined,
    };

    if (!payload.action) return;

    const hashBase = { ...payload, ts: new Date().toISOString() };
    const data = { ...payload, hash: sha256(hashBase) }; // NOT NULL

    await auditPrisma.auditLog.create({ data });
  },
  { connection, prefix, concurrency }
);

const events = new QueueEvents(name, { connection, prefix });

worker.on('error', (err) => { console.error('[audit-worker] error', err); });
worker.on('failed', (job, err) => { console.warn('[audit-worker] failed', { jobId: job?.id, err }); });
worker.on('completed', (job) => { console.info('[audit-worker] completed', { jobId: job?.id }); });

events.on('failed', (evt) => { console.warn('[audit-events] failed', { jobId: evt.jobId, reason: evt.failedReason }); });
events.on('completed', (evt) => { console.info('[audit-events] completed', { jobId: evt.jobId }); });

async function shutdown() {
  try { await worker.close(); } catch {}
  try { await events.close(); } catch {}
  try { await auditPrisma.$disconnect(); } catch {}
  try { connection.disconnect(); } catch {}
  process.exit(0);
}
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
