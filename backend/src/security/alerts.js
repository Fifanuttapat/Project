// backend/src/security/alerts.js
export async function notifyReuse(opts = {}) {
  const {
    userId,
    sessionId,
    sid,
    ip,
    deviceId,
    userAgent,
    reason,
    when,
  } = opts;

  const url = process.env.SECURITY_WEBHOOK_URL;
  if (!url) return;

  const payload = {
    text:
      '🚨 Refresh token reuse detected\n' +
      `userId=${userId ?? '-'}\n` +
      `sid=${sessionId ?? sid ?? '-'}\n` +
      `ip=${ip ?? '-'}\n` +
      `deviceId=${deviceId ?? '-'}\n` +
      `reason=${reason ?? '-'}\n` +
      `userAgent=${userAgent ?? '-'}\n` +
      `time=${when ?? new Date().toISOString()}`,
  };

  try {
    const f = globalThis.fetch ?? (await import('node-fetch')).default;
    await f(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
  } catch {}
}

export default { notifyReuse };
