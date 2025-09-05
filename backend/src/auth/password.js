// backend/src/auth/password.js
let bcryptLib;
try {
  const m = await import('bcrypt');
  bcryptLib = m.default || m;
} catch {
  const m = await import('bcryptjs');
  bcryptLib = m.default || m;
}

const SALT_ROUNDS = Number(process.env.BCRYPT_SALT_ROUNDS ?? 12);

export async function hashPassword(password) {
  return bcryptLib.hash(password, SALT_ROUNDS);
}

export async function verifyPassword(plain, hash) {
  if (!hash || !plain) return false;
  return bcryptLib.compare(plain, hash);
}
