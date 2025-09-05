// backend/src/utils/mailer.js
import logger from '../logger.js';

const DISABLED = process.env.MAILER_DISABLED === '1';

let transporterPromise = null;

async function getTransporter() {
  if (DISABLED) return null;
  if (transporterPromise) return transporterPromise;

  transporterPromise = (async () => {
    const nodemailer = (await import('nodemailer')).default || (await import('nodemailer'));
    const host = process.env.SMTP_HOST;
    const port = Number(process.env.SMTP_PORT ?? 587);
    const user = process.env.SMTP_USER || undefined;
    const pass = process.env.SMTP_PASS || undefined;
    const secure = port === 465;

    return nodemailer.createTransport({
      host,
      port,
      secure,
      auth: user && pass ? { user, pass } : undefined,
    });
  })();

  return transporterPromise;
}

function defaultFrom() {
  const name = process.env.APP_NAME || 'App';
  return process.env.MAIL_FROM || `${name} <no-reply@localhost>`;
}

function fallbackText(html) {
  if (!html) return undefined;
  try {
    return html
      .replace(/<style[\s\S]*?<\/style>/gi, '')
      .replace(/<[^>]+>/g, '')
      .replace(/\s+/g, ' ')
      .trim();
  } catch {
    return undefined;
  }
}

function appUrl() {
  return (
    process.env.APP_URL ||
    process.env.APP_PUBLIC_URL ||
    process.env.API_BASE_URL ||
    'http://localhost:3001'
  );
}

export async function sendMail(to, subject, html, opts = {}) {
  const msg = {
    from: defaultFrom(),
    to,
    subject,
    html,
    text: opts.text ?? fallbackText(html),
    headers: opts.headers,
    attachments: opts.attachments,
  };

  if (DISABLED) {
    logger.info({ to, subject }, 'MAILER_DISABLED: suppressed');
    return { suppressed: true, to, subject };
  }

  const tx = await getTransporter();
  const info = await tx.sendMail(msg);
  logger.info({ to, subject, messageId: info.messageId }, 'email sent');
  return info;
}

export async function sendEmailVerification(to, token) {
  const url = `${appUrl()}/verify-email?token=${encodeURIComponent(token)}`;
  const html = `
    <p>Verify your email</p>
    <p><a href="${url}">${url}</a></p>
    <p>Token: <code>${token}</code></p>
  `;
  const info = await sendMail(to, 'Verify your email', html);
  if (process.env.EMAIL_VERIFY_DEBUG === '1') logger.info({ token, url }, 'email-verify-debug');
  return info;
}

export async function sendPasswordReset(to, token) {
  const url = `${appUrl()}/reset-password?token=${encodeURIComponent(token)}`;
  const html = `
    <p>Reset your password</p>
    <p><a href="${url}">${url}</a></p>
    <p>Token: <code>${token}</code></p>
  `;
  const info = await sendMail(to, 'Reset your password', html);
  if (process.env.PASSWORD_RESET_DEBUG === '1') logger.info({ token, url }, 'password-reset-debug');
  return info;
}

export async function sendAccountDeletionConfirm(to, token) {
  const url = `${appUrl()}/confirm-delete?token=${encodeURIComponent(token)}`;
  const html = `
    <p>Confirm account deletion</p>
    <p><a href="${url}">${url}</a></p>
    <p>Token: <code>${token}</code></p>
  `;
  return sendMail(to, 'Confirm account deletion', html);
}

export default {
  sendMail,
  sendEmailVerification,
  sendPasswordReset,
  sendAccountDeletionConfirm,
};
