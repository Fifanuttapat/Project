// src/security/backupCodes.js
import crypto from 'crypto';
import bcrypt from 'bcryptjs';

export function generateBackupCodes(count = 10) {
  // โค้ด 10 ตัว, ยาว 10 ตัวอักษร [A-Z2-9] อ่านง่าย
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  return Array.from({ length: count }, () =>
    Array.from({ length: 10 }, () => alphabet[Math.floor(Math.random() * alphabet.length)]).join('')
  );
}

export async function hashCodes(codes) {
  return Promise.all(codes.map(async (c) => ({
    code: c,
    hash: await bcrypt.hash(c, 12),
  })));
}
