// backend/src/queues/privacy.queue.js
import logger from '../logger.js';

let enabled = true;
let exportQueue = null;
let deleteQueue = null;

const PREFIX = process.env.QUEUE_PREFIX || 'petmatch';
const REDIS_URL = process.env.REDIS_URL || 'redis://127.0.0.1:6379';
const QUEUE_EXPORT_NAME = (process.env.QUEUE_EXPORT_NAME || 'privacy.export').replace(/:/g, '.');
const QUEUE_DELETE_NAME = (process.env.QUEUE_DELETE_NAME || 'privacy.delete').replace(/:/g, '.');

try {
  const { Queue } = await import('bullmq');
  const IORedis = (await import('ioredis')).default;
  const connection = new IORedis(REDIS_URL, {
    maxRetriesPerRequest: null,
    enableReadyCheck: false,
  });
  const opts = { connection, prefix: PREFIX };
  exportQueue = new Queue(QUEUE_EXPORT_NAME, opts);
  deleteQueue = new Queue(QUEUE_DELETE_NAME, opts);
} catch {
  enabled = false;
}

export async function enqueueExportJob(payload) {
  if (enabled && exportQueue) {
    await exportQueue.add('export', payload, {
      attempts: 3,
      backoff: { type: 'exponential', delay: 30_000 },
      removeOnComplete: 100,
      removeOnFail: 1000,
    });
  } else {
    logger.info({ payload }, 'queue.export.stub');
  }
}

export async function enqueueDeleteNow(payload) {
  if (enabled && deleteQueue) {
    await deleteQueue.add('deleteNow', payload, {
      attempts: 3,
      backoff: { type: 'exponential', delay: 30_000 },
      removeOnComplete: 100,
      removeOnFail: 1000,
    });
  } else {
    logger.info({ payload }, 'queue.delete.stub');
  }
}

export { exportQueue, deleteQueue };
export default { enqueueExportJob, enqueueDeleteNow, exportQueue, deleteQueue };
