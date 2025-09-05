import 'dotenv/config';
import { randomUUID } from 'crypto';
import { PrismaClient } from '@prisma/client';

const prisma = new PrismaClient();

async function main() {
  const rows = await prisma.session.findMany({
    where: { rtJti: null },
    select: { id: true },
  });

  console.log(`Found ${rows.length} sessions to backfill rtJti...`);

  for (const r of rows) {
    await prisma.session.update({
      where: { id: r.id },
      data: { rtJti: randomUUID() },
    });
  }

  console.log('✅ Backfill complete');
}

main()
  .catch((e) => { console.error(e); process.exit(1); })
  .finally(async () => { await prisma.$disconnect(); });
