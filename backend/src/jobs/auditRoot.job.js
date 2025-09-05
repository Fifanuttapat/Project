// src/jobs/auditRoot.job.js
import { computeDailyRoot } from '../audit/audit.service.js';
import logger from '../logger.js';

function utcYmd(d) {
  return new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate()));
}

async function runFor(date) {
  try {
    const res = await computeDailyRoot(utcYmd(date));
    if (res) logger.info({ day: utcYmd(date).toISOString().slice(0,10), ...res }, 'AUDIT_ROOT_COMPUTED');
  } catch (e) {
    logger.warn({ err: e?.stack || String(e) }, 'AUDIT_ROOT_FAILED');
  }
}

export function startAuditRootJob() {
  const now = new Date();
  awaitPromise(runFor(new Date(now.getTime() - 24*60*60*1000)));
  awaitPromise(runFor(now));

  const t = setInterval(() => { runFor(new Date()); }, 15 * 60 * 1000);
  t.unref?.();
  return () => clearInterval(t);
}

function awaitPromise(p) { Promise.resolve(p).catch(() => {}); }
