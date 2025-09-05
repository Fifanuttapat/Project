// src/feed.routes.js
import express from 'express';
import rateLimit from 'express-rate-limit';
import { z } from 'zod';
import { getFeed } from './feed.service.js';

const router = express.Router();

const limiter = rateLimit({
  windowMs: 60 * 1000,
  max: 60,
  standardHeaders: true,
  legacyHeaders: false,
});
router.use(limiter);

const QuerySchema = z.object({
  limit: z.coerce.number().int().min(1).max(100).default(50),
  offset: z.coerce.number().int().min(0).default(0),
});

router.get('/', async (req, res) => {
  const userId = Number(req.user?.id);
  if (!Number.isFinite(userId)) return res.status(401).json({ message: 'Unauthorized' });

  const parsed = QuerySchema.safeParse(req.query);
  if (!parsed.success) return res.status(400).json({ message: 'Invalid query', issues: parsed.error.issues });

  try {
    const data = await getFeed(userId, parsed.data);
    res.json(data);
  } catch (e) {
    res.status(500).json({ message: 'Server error' });
  }
});

export default router;
