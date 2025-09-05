// src/audit/producer.js
import { Queue } from 'bullmq';

const name = process.env.AUDIT_QUEUE_NAME || 'audit';
const prefix = process.env.QUEUE_PREFIX || undefined;
const connection = { url: process.env.REDIS_URL };

let q;
function getQueue() {
  if (!q) q = new Queue(name, { connection, prefix });
  return q;
}

export async function writeAuditLog(evt) {
  try {
    await getQueue().add(
      'write',
      {
        action: evt.action,
        actorUserId: evt.actorUserId ?? null,
        targetUserId: evt.targetUserId ?? null,
        ip: evt.ip ?? null,
        ua: evt.ua ?? null,
        reqId: evt.reqId ?? null,
        tenantId: evt.tenantId ?? null,
        meta: evt.meta ?? undefined,
      },
      {
        attempts: 3,
        backoff: { type: 'exponential', delay: 500 },
        removeOnComplete: 1000,
        removeOnFail: 5000,
      }
    );
  } catch {}
}
