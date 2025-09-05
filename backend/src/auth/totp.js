// backend/src/auth/totp.js
import { prisma } from '../prisma.js';
import speakeasy from 'speakeasy';

export async function verifyTotpIfRequired(userId, totp) {
  const record = await prisma.mFATOTP.findUnique({ where: { userId } });
  if (!record || !record.isEnabled) return true;
  if (!totp) return false;
  return speakeasy.totp.verify({
    secret: record.secretBase32,
    encoding: 'base32',
    token: totp,
    window: 1,
  });
}
