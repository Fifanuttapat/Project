import rateLimit from 'express-rate-limit';

const ENABLED = process.env.NODE_ENV !== 'test' && process.env.RATE_LIMIT_ENABLED !== '0';

function sanitizeIp(input) {
  return String(input || '')
    .split(',')[0]
    .trim()
    .replace(/[^a-zA-Z0-9_-]/g, '-');
}

export function rateLimitStrict(bucket = 'default', max = 5, windowMs = 60_000, opts = {}) {
  if (!ENABLED) return (_req, _res, next) => next();

  return rateLimit({
    ...opts,
    validate: false,
    windowMs: Number(windowMs),
    max: Number(max),
    standardHeaders: true,
    legacyHeaders: false,
    message: { message: 'Too many requests' },
    keyGenerator: (req) => {
      const uid = req.user?.id ? `u${req.user.id}` : 'u-';
      const devHeader = req.headers['x-device-id'] || '';
      const dev = devHeader ? `d${String(devHeader).slice(0, 64)}` : 'd-';
      const ip = sanitizeIp(req.ip || req.headers['x-forwarded-for'] || req.socket?.remoteAddress || '-');
      return `${bucket}|${uid}|${dev}|i${ip}`;
    },
  });
}

export default rateLimitStrict;
