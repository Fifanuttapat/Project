import 'dotenv/config';
import bcrypt from 'bcryptjs';
import { prisma } from '../src/prisma.js';

async function main() {
  const email = process.env.SEED_EMAIL || 'you@example.com';
  const password = process.env.SEED_PASSWORD || 'YourStrongPass1!';
  const rounds = Number(process.env.BCRYPT_SALT_ROUNDS ?? 12);

  const salt = await bcrypt.genSalt(rounds);
  const passwordHash = await bcrypt.hash(password, salt);

  const user = await prisma.user.upsert({
    where: { email },
    update: { passwordHash, emailVerifiedAt: new Date(), status: 'ACTIVE' },
    create: { email, passwordHash, emailVerifiedAt: new Date(), status: 'ACTIVE' },
  });

  console.log('Seeded user:', { id: user.id, email, password });
}

main()
  .then(() => prisma.$disconnect())
  .catch(async (e) => {
    console.error(e);
    await prisma.$disconnect();
    process.exit(1);
  });
