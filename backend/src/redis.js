import Redis from 'ioredis';
import logger from './logger.js';

const redis = new Redis(process.env.REDIS_URL ?? 'redis://127.0.0.1:6379', {
  maxRetriesPerRequest: 0,
  enableReadyCheck: true,
  retryStrategy: (times) => Math.min(1000 * 2 ** times, 30000),
  reconnectOnError: (err) => /READONLY|ETIMEDOUT|ECONNRESET|EAI_AGAIN/i.test(err?.message ?? ''),
  lazyConnect: true,
});

redis.on('error', (err) => logger?.error ? logger.error({ err }, 'redis error') : console.error('redis error', err));
redis.on('connect', () => logger?.info?.('redis connect'));
redis.on('ready',   () => logger?.info?.('redis ready'));
redis.on('end',     () => logger?.warn?.('redis connection ended'));

await redis.connect();
export default redis;
