// backend/src/logger.js
import pino from 'pino';

const level = process.env.LOG_LEVEL || 'info';
const isDev = process.env.NODE_ENV !== 'production';

let logger;

if (isDev) {
  try {
    // โหลด pino-pretty เฉพาะตอน dev (dynamic import)
    const { default: pretty } = await import('pino-pretty');
    const stream = pretty({
      colorize: true,
      singleLine: true,
      translateTime: 'SYS:standard',
      ignore: 'pid,hostname',
    });
    logger = pino({ level }, stream);
  } catch (err) {
    console.warn('⚠️ ไม่สามารถโหลด pino-pretty — จะใช้ JSON log แทน');
    logger = pino({ level });
  }
} else {
  // production เก็บเป็น JSON logs
  logger = pino({ level });
}

export default logger;
