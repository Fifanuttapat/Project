// src/audit/queue.js
import { Queue } from 'bullmq';
import redis from '../redis.js';

const name = process.env.AUDIT_QUEUE_NAME || 'audit';
const prefix = process.env.QUEUE_PREFIX || 'petmatch';

export const auditQueue = new Queue(name, { connection: redis.duplicate(), prefix });
