import dayjs from 'dayjs';
import bcrypt from 'bcryptjs';
import { randomUUID } from 'crypto';
import { prisma } from '../prisma.js';
import { signAccessToken, signRefreshToken } from './jwt.js';

const SESSION_TTL_DAYS = Number(process.env.SESSION_TTL_DAYS || 7);

export async function issueTokensForLogin({ user, deviceId, ip, userAgent }) {
  const rtJti = randomUUID();
  const session = await prisma.session.create({
    data: {
      userId: user.id,
      deviceId: deviceId || 'unknown',
      rtJti,
      userAgent: userAgent || null,
      ip: ip || null,
      expiresAt: dayjs().add(SESSION_TTL_DAYS, 'day').toDate(),
      refreshTokenHash: 'pending',
    },
    select: { id: true },
  });

  const emailVerified = !!user.emailVerifiedAt;

  const accessToken = signAccessToken({
    sub: user.id,
    email: user.email,
    sid: session.id,
    email_verified: emailVerified,
  });
  const refreshToken = signRefreshToken({
    sub: user.id,
    email: user.email,
    sid: session.id,
    rtJti,
  });

  const refreshTokenHash = await bcrypt.hash(refreshToken, 12);
  await prisma.session.update({
    where: { id: session.id },
    data: { refreshTokenHash },
  });

  return { accessToken, refreshToken, emailVerified };
}
