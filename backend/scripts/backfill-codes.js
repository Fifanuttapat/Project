// scripts/backfill-codes.js (ESM)
import 'dotenv/config';
import { prisma } from '../src/prisma.js';

function gen6() {
  // สุ่มเลข 6 หลัก 000000-999999
  return String(Math.floor(Math.random() * 1_000_000)).padStart(6, '0');
}

/**
 * เติม ownerCode ให้ Owner ที่ยังว่าง (NULL ในฐานข้อมูล)
 * ใช้ $queryRaw เพื่อหลีกเลี่ยง Prisma validation บนฟิลด์ non-null
 */
async function backfillOwnerCodes() {
  const rows = await prisma.$queryRaw`
    SELECT id FROM "Owner" WHERE "ownerCode" IS NULL ORDER BY id ASC
  `;
  let updated = 0;

  for (const r of rows) {
    for (let tries = 0; tries < 20; tries++) {
      const code = gen6();
      try {
        await prisma.owner.update({
          where: { id: r.id },
          data: { ownerCode: code },
        });
        updated++;
        break; // สำเร็จ → ออกจากลูปรีทราย
      } catch (e) {
        if (e?.code === 'P2002') continue; // unique ชน → ลองใหม่
        throw e; // อื่น ๆ โยนต่อ
      }
    }
  }

  return { total: rows.length, updated };
}

/**
 * เติม petCode ให้ Pet ที่ยังว่าง (NULL)
 * สคีมาปัจจุบัน petCode เป็น String? @unique @db.Char(6)
 */
async function backfillPetCodes() {
  const rows = await prisma.$queryRaw`
    SELECT id FROM "Pet" WHERE "petCode" IS NULL ORDER BY id ASC
  `;
  let updated = 0;

  for (const r of rows) {
    for (let tries = 0; tries < 20; tries++) {
      const code = gen6();
      try {
        await prisma.pet.update({
          where: { id: r.id },
          data: { petCode: code },
        });
        updated++;
        break;
      } catch (e) {
        if (e?.code === 'P2002') continue; // ชน unique → สุ่มใหม่
        throw e;
      }
    }
  }

  return { total: rows.length, updated };
}

try {
  const owners = await backfillOwnerCodes();
  const pets   = await backfillPetCodes();

  console.log(`Owner codes: ${owners.updated}/${owners.total} filled`);
  console.log(`Pet codes:   ${pets.updated}/${pets.total} filled`);

  if (owners.updated < owners.total || pets.updated < pets.total) {
    console.warn('⚠️ Some rows could not be filled after retries. Run again if needed.');
  } else {
    console.log('✅ Backfill complete');
  }
} catch (e) {
  console.error(e);
  process.exit(1);
} finally {
  await prisma.$disconnect();
}
