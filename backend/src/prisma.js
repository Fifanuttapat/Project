import { PrismaClient } from '@prisma/client';

const isProd = process.env.NODE_ENV === 'production';

export const prisma =
  globalThis.__prisma ??
  new PrismaClient({
    errorFormat: isProd ? 'minimal' : 'pretty',
    log: [
      { level: 'error', emit: 'event' },
      { level: 'warn', emit: 'event' },
      ...(process.env.PRISMA_LOG_QUERIES === '1' ? [{ level: 'query', emit: 'event' }] : []),
    ],
  });

if (!isProd) globalThis.__prisma = prisma;

if (process.env.PRISMA_LOG_QUERIES === '1') {
  prisma.$on('query', (e) => {
    console.debug(`[prisma] ${e.query} :: ${e.params} :: ${e.duration}ms`);
  });
}
prisma.$on('warn', (e) => console.warn('[prisma]', e.message));
prisma.$on('error', (e) => console.error('[prisma]', e.message));
