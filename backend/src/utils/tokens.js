import crypto from 'node:crypto';

export function createToken(length = 48) {
  return crypto.randomBytes(length).toString('base64url');
}

export function sha256(input) {
  return crypto.createHash('sha256').update(String(input)).digest('hex');
}

export function safeEqual(a, b) {
  try {
    const ab = Buffer.from(String(a));
    const bb = Buffer.from(String(b));
    if (ab.length !== bb.length) return false;
    return crypto.timingSafeEqual(ab, bb);
  } catch {
    return false;
  }
}

export default { createToken, sha256, safeEqual };
