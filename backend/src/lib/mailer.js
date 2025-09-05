// backend/src/lib/mailer.js  (ESM, JavaScript)
import nodemailer from 'nodemailer';

const port = Number(process.env.SMTP_PORT ?? 587);
const host = process.env.SMTP_HOST || '';
const user = process.env.SMTP_USER || '';
const pass = process.env.SMTP_PASS || '';
const DISABLED = process.env.MAILER_DISABLED === '1';

/** สร้างทรานสปอร์ต:
 * - ถ้ามีค่า SMTP ครบ → ใช้ SMTP จริง
 * - ถ้า MAILER_DISABLED=1 หรือไม่ได้ตั้งค่า → ใช้ jsonTransport (ไม่ส่งจริง, log ออกคอนโซล)
 */
const transporter = (() => {
  if (DISABLED || !host || !user || !pass) {
    // โหมด DEV/Fallback: ไม่ส่งจริง แต่ให้ payload ออกคอนโซลเพื่อทดสอบได้
    return nodemailer.createTransport({ jsonTransport: true });
  }
  return nodemailer.createTransport({
    host,
    port,
    secure: port === 465, // true ถ้าใช้ 465 (SSL)
    auth: { user, pass },
  });
})();

/** ตรวจว่าเมลเซิร์ฟเวอร์พร้อมหรือไม่ (optional เรียกตอนบูต) */
export async function verifyMailer() {
  try {
    const ok = await transporter.verify();
    if (ok === true) {
      // SMTP จริง
      // eslint-disable-next-line no-console
      console.log('[mailer] SMTP ready:', host, `port=${port}`, 'secure=' + (port === 465));
    } else {
      // jsonTransport
      // eslint-disable-next-line no-console
      console.log('[mailer] Using jsonTransport (DEV fallback). Emails will NOT be sent.');
    }
  } catch (e) {
    // eslint-disable-next-line no-console
    console.warn('[mailer] verify failed:', e?.message);
  }
}

/**
 * ส่งอีเมลยืนยันตัวตน
 * @param {string} to - ผู้รับ
 * @param {string} link - ลิงก์ยืนยัน (ต้องเป็น absolute URL)
 */
export async function sendVerifyEmail(to, link) {
  const appName = process.env.APP_NAME ?? 'PetMatch';
  const from = process.env.MAIL_FROM ?? `"${appName}" <no-reply@yourdomain.com>`;

  // เนื้อหาแบบข้อความล้วน (สำรอง)
  const text = [
    `Verify your email for ${appName}`,
    '',
    `Please click the link below to confirm your email (expires in 24 hours):`,
    link,
    '',
    `If you didn't request this, you can safely ignore this email.`,
  ].join('\n');

  // เนื้อหาแบบ HTML
  const html = `
    <div style="font-family:system-ui,Segoe UI,Roboto,Arial;max-width:560px;margin:auto;line-height:1.6">
      <h2 style="margin:0 0 12px 0">${appName} — Verify your email</h2>
      <p>Thanks for signing up. Please confirm your email by clicking the button below:</p>
      <p>
        <a href="${link}"
           style="display:inline-block;padding:10px 16px;border-radius:8px;background:#0ea5e9;color:#fff;text-decoration:none">
           Confirm email
        </a>
      </p>
      <p>If the button doesn't work, copy and paste this URL:</p>
      <p style="word-break:break-all"><code>${link}</code></p>
      <p style="color:#64748b">This link expires in 24 hours.</p>
    </div>
  `;

  const info = await transporter.sendMail({
    from,
    to,
    subject: 'Confirm your email',
    text,
    html,
  });

  // ถ้าเป็น jsonTransport/DEV จะได้ payload กลับมาใน message (ไม่ส่งจริง)
  if (info?.message && (!host || DISABLED)) {
    // eslint-disable-next-line no-console
    console.log('[mailer][DEV] Email payload:', info.message.toString());
  }

  return info;
}

// (ออปชัน) export ไว้ใช้ทดสอบขั้นสูง
export { transporter };
