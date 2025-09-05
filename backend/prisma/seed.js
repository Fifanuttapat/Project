// prisma/seed.js
import { PrismaClient } from '@prisma/client'
import bcrypt from 'bcryptjs'         // ✅ ใช้ bcryptjs (pure JS)
import 'dotenv/config'                // ✅ โหลด .env ถ้ามี

const prisma = new PrismaClient()

async function main() {
  const passwordHash = await bcrypt.hash('Admin123!', 10)

  const admin = await prisma.user.upsert({
    where: { email: 'admin@example.com' },
    update: {},
    create: {
      email: 'admin@example.com',
      passwordHash,
      role: 'ADMIN',
      name: 'Administrator',
      settings: { create: {} },
      owner: {
        create: { displayName: 'Admin Owner', phone: '0123456789' }
      }
    },
  })

  console.log('✅ Seed completed:', admin)
}

main()
  .catch((e) => {
    console.error('❌ Seed failed:', e)
    process.exit(1)
  })
  .finally(async () => {
    await prisma.$disconnect()
  })
