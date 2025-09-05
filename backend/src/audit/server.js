import express from 'express';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import cors from 'cors';
import router from './audit.routes.js';
import { requireAdmin } from './audit.sec.js';

const app = express();
app.use(express.json({ limit: '1mb' }));
app.use(helmet());
app.use(cors({ origin: (process.env.CORS_ORIGIN || '').split(',').filter(Boolean), credentials: true }));
app.use(rateLimit({ windowMs: 60_000, max: 300, standardHeaders: true, legacyHeaders: false }));

app.get('/health', (_req, res) => res.json({ ok: true }));
app.use('/admin/audit-logs', requireAdmin, router);

const port = Number(process.env.AUDIT_PORT || 3011);
const host = process.env.AUDIT_HOST || '0.0.0.0';
app.listen(port, host, () => console.log(`[audit] listening on ${host}:${port}`));
