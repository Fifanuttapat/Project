// src/security/totp.js
import { authenticator } from 'otplib';

const STEP = Number(process.env.TOTP_STEP_SEC || 30);
const DIGITS = Number(process.env.TOTP_DIGITS || 6);
const WINDOW = Number(process.env.TOTP_WINDOW || 1);
const ALGO = (process.env.TOTP_ALGORITHM || 'sha1').toLowerCase();

function applyOptions() {
  authenticator.options = {
    step: STEP,
    digits: DIGITS,
    algorithm: ALGO,
    window: WINDOW,
  };
}

applyOptions();

export function genSecret(length = 20) {
  applyOptions();
  return authenticator.generateSecret(length);
}

export function verifyTotp({ secretBase32, token }) {
  applyOptions();
  const code = String(token ?? '').trim().replace(/[\s-]+/g, '');
  if (!new RegExp(`^\\d{${DIGITS}}$`).test(code)) return false;
  return authenticator.check(code, secretBase32);
}

export function toOtpAuthURL({ userEmail, secretBase32, issuer = process.env.OTP_ISSUER || 'PetMatch' }) {
  applyOptions();
  return authenticator.keyuri(userEmail, issuer, secretBase32);
}
