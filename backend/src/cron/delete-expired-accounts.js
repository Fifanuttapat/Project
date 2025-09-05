import { prisma } from '../prisma.js';
import { s3DeleteUserObjects } from '../storage/s3-delete.js';

export async function deleteExpiredAccounts() {
  const dueUsers = await prisma.user.findMany({
    where: { status: 'PENDING_DELETE', deletionScheduledAt: { lte: new Date() } },
    select: { id: true },
  });

  for (const u of dueUsers) {
    // ลบ/ทำให้ไม่ระบุตัวตน (เพื่อความสอดคล้อง ใช้ immediate flow)
    const assets = await prisma.mediaAsset.findMany({ where: { userId: u.id } });
    if (assets.length) {
      await s3DeleteUserObjects(assets.map(a => a.key));
      await prisma.mediaAsset.deleteMany({ where: { userId: u.id } });
    }
    await prisma.session.deleteMany({ where: { userId: u.id } });
    await prisma.accountDeletionToken.deleteMany({ where: { userId: u.id } });

    await prisma.$transaction(async (tx) => {
      const email = `deleted-${u.id}-${Date.now()}@example.invalid`;
      await tx.user.update({
        where: { id: u.id },
        data: {
          email,
          passwordHash: 'x', // random ไว้ก็ได้
          displayName: `Deleted User #${u.id}`,
          phone: null,
          status: 'DELETED',
          deletedAt: new Date(),
          deletionScheduledAt: null,
        },
      });
      await tx.auditLog.create({ data: { userId: u.id, event: 'ACCOUNT_DELETED', meta: { mode: 'scheduled' } } });
    });
  }
}
