// scripts/seed-geo.js
import { PrismaClient } from '@prisma/client';
const prisma = new PrismaClient();

function jitter(n) {
  return (Math.random() - 0.5) * n; // ~[-n/2, n/2]
}

async function main() {
  // เลือกผู้ใช้ล่าสุดเป็น viewer (คุณ)
  const viewer = await prisma.user.findFirst({ orderBy: { id: 'desc' } });
  if (!viewer) throw new Error('No user found. Please register/login first.');

  // ตั้งพิกัดศูนย์กลาง (กรุงเทพ) หรือแก้เป็นพิกัดที่อยากทดสอบ
  const center = { lat: 13.7563, lon: 100.5018 };

  // Upsert Owner/Settings ของคุณ (viewer)
  await prisma.owner.upsert({
    where: { userId: viewer.id },
    create: {
      userId: viewer.id,
      displayName: viewer.name ?? 'You',
      lat: center.lat,
      lon: center.lon,
    },
    update: {
      lat: center.lat,
      lon: center.lon,
    },
  });

  await prisma.userSettings.upsert({
    where: { userId: viewer.id },
    create: {
      userId: viewer.id,
      discoverable: true,
      profileVisibility: 'EVERYONE',
      allowMessagesFrom: 'EVERYONE',
      shareApproxLocation: true,
      locationFuzzMeters: 1000,
      maxDistanceKm: 50,
      allowDataExport: true,
      showOnlineStatus: true,
    },
    update: {},
  });

  // สร้างเพื่อนบ้าน 3 คน อยู่รัศมี ~1-2 กม.
  const ts = Date.now();
  for (let i = 1; i <= 3; i++) {
    const email = `seed+${ts}+${i}@example.com`;
    const u = await prisma.user.create({
      data: { email, passwordHash: 'seed' },
    });
    await prisma.owner.create({
      data: {
        userId: u.id,
        displayName: `Seed #${i}`,
        bio: 'Nearby test user',
        lat: center.lat + jitter(0.02), // ~2km
        lon: center.lon + jitter(0.02),
      },
    });
    await prisma.userSettings.create({
      data: {
        userId: u.id,
        discoverable: true,
        profileVisibility: 'EVERYONE',
        allowMessagesFrom: 'EVERYONE',
        shareApproxLocation: true,
        locationFuzzMeters: 1500,
        maxDistanceKm: 50,
        allowDataExport: true,
        showOnlineStatus: true,
      },
    });
  }

  // Backfill/ซิงค์ geo (ต้องเปิด PostGIS แล้ว)
  try {
    await prisma.$executeRaw`
      UPDATE "Owner"
      SET "geo" = ST_SetSRID(ST_MakePoint("lon","lat"),4326)::geography
      WHERE "lat" IS NOT NULL AND "lon" IS NOT NULL AND "geo" IS NULL
    `;
  } catch (e) {
    console.warn('Geo backfill skipped (PostGIS not ready?):', e.message);
  }

  console.log('Seed done.');
}

main().catch(e => {
  console.error(e);
  process.exit(1);
}).finally(async () => {
  await prisma.$disconnect();
});
