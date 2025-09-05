// backend/scripts/seed.ts
import 'dotenv/config';
import { prisma } from '../src/prisma.js';
import bcrypt from 'bcrypt';

async function main() {
  const email = 'owner@example.com';
  const password = 'Passw0rd!';
  const passwordHash = await bcrypt.hash(password, 10);

  // 1) upsert ผู้ใช้ (ให้ DB สร้าง memberCode อัตโนมัติ)
  const user = await prisma.user.upsert({
    where: { email },
    update: {}, // ไม่แก้ไขอะไรถ้ามีอยู่แล้ว
    create: {
      email,
      passwordHash,
      role: 'OWNER',
    },
    select: { id: true, memberCode: true },
  });

  // 2) upsert owner ที่ผูกกับ user (ให้ DB สร้าง ownerCode อัตโนมัติ)
  const owner = await prisma.owner.upsert({
    where: { userId: user.id },
    update: {}, // ไม่แก้ไขถ้ามีอยู่แล้ว
    create: {
      userId: user.id,
      displayName: 'Fifa',
      bio: 'รักหมาแมว',
    },
    select: { id: true, ownerCode: true },
  });

  console.log(`✅ Seed สำเร็จ
Email: ${email}
Password: ${password}
User ID: ${user.id}
Member Code: ${user.memberCode}
Owner Code: ${owner.ownerCode}`);
}

main()
  .catch((e) => {
    console.error(e);
    process.exit(1);
  })
  .finally(async () => {
    await prisma.$disconnect();
  });
