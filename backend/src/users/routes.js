// backend/src/users/routes.js (ESM)
import express from 'express';
import { z, ZodError } from 'zod';
import bcrypt from 'bcryptjs';
import { prisma } from '../prisma.js';
import { requireAuth } from '../auth/middleware.js';

const router = express.Router();

// ต้องมี access token ทุกเส้น
router.use(requireAuth);

// GET /users/me
router.get('/me', async (req, res) => {
  const user = await prisma.user.findUnique({
    where: { id: req.user.id },
    select: { id: true, email: true, name: true, createdAt: true, updatedAt: true },
  });
  if (!user) return res.status(404).json({ message: 'User not found' });
  res.json({ user });
});

// PATCH /users/me  (อัปเดตชื่อ/อีเมล)
router.patch('/me', async (req, res) => {
  try {
    const body = z
      .object({
        name: z.string().trim().min(1).max(80).optional(),
        email: z.string().email().optional(),
      })
      .parse(req.body);

    if (body.email) {
      const exists = await prisma.user.findUnique({ where: { email: body.email.toLowerCase() } });
      if (exists && exists.id !== req.user.id) {
        return res.status(409).json({ message: 'Email already in use' });
      }
    }

    const user = await prisma.user.update({
      where: { id: req.user.id },
      data: {
        ...(body.name ? { name: body.name } : {}),
        ...(body.email ? { email: body.email.toLowerCase() } : {}),
      },
      select: { id: true, email: true, name: true, updatedAt: true },
    });

    res.json({ user });
  } catch (e) {
    if (e instanceof ZodError) {
      return res.status(400).json({ message: 'Bad request', issues: e.issues });
    }
    console.error(e);
    res.status(500).json({ message: 'Server error' });
  }
});

// POST /users/change-password
router.post('/change-password', async (req, res) => {
  try {
    const body = z
      .object({
        currentPassword: z.string().min(1),
        newPassword: z.string().min(8),
      })
      .parse(req.body);

    const user = await prisma.user.findUnique({ where: { id: req.user.id } });
    if (!user) return res.status(404).json({ message: 'User not found' });

    const ok = await bcrypt.compare(body.currentPassword, user.passwordHash);
    if (!ok) return res.status(401).json({ message: 'Current password is incorrect' });

    const saltRounds = Number(process.env.BCRYPT_SALT_ROUNDS || 12);
    const newHash = await bcrypt.hash(body.newPassword, saltRounds);
    await prisma.user.update({
      where: { id: user.id },
      data: { passwordHash: newHash },
    });

    res.json({ ok: true });
  } catch (e) {
    if (e instanceof ZodError) {
      return res.status(400).json({ message: 'Bad request', issues: e.issues });
    }
    console.error(e);
    res.status(500).json({ message: 'Server error' });
  }
});

export default router;
