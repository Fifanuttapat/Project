// scripts/audit-test.mjs
import { Queue } from 'bullmq';

const name = process.env.AUDIT_QUEUE_NAME || 'audit';
const prefix = process.env.QUEUE_PREFIX || 'petmatch';
const connection = { url: process.env.REDIS_URL || 'redis://127.0.0.1:6380' };

const q = new Queue(name, { connection, prefix });

await q.add('write', {
  action: 'ADMIN_ACTION',
  actorType: 'SYSTEM',
  status: 'SUCCESS',
  severity: 'LOW',
  message: 'manual test via script',
  meta: { from: 'manual', at: new Date().toISOString() }
});

await q.close();
console.log('queued');
