import { Router } from 'express';
import { prisma } from '../prisma.js';
import { z } from 'zod';

// เลือกคอลัมน์ที่จะ “เปิดเผย” ออก API (ลด PII)
const ownerSelect = {
  id: true,
  userId: true,
  displayName: true,
  phone: true,
  bio: true,
  // ตัวอย่างการเก็บพิกัด: แยก lat/lon (หรือใช้ PostGIS/MySQL POINT ก็ได้)
  lat: true,
  lon: true,
  // preferences ตัวอย่าง (สายพันธุ์ที่สนใจ, ระยะทาง ฯลฯ)
  preferences: true,
  createdAt: true,
  updatedAt: true,
};

// สคีมาที่อนุญาตให้แก้ไข (partial)
const patchSchema = z.object({
  displayName: z.string().min(1).max(80).optional(),
  phone: z.string().min(6).max(30).optional(),
  bio: z.string().max(500).optional(),
  lat: z.number().gte(-90).lte(90).optional(),
  lon: z.number().gte(-180).lte(180).optional(),
  preferences: z
    .object({
      gender: z.enum(['MALE', 'FEMALE', 'ANY']).optional(),
      breeds: z.array(z.string()).max(50).optional(),
      radiusKm: z.number().min(1).max(200).optional(),
    })
    .partial()
    .optional(),
});

const router = Router();

/**
 * GET /owners/me
 * - ดึงโปรไฟล์เจ้าของของ “ผู้ใช้ที่ล็อกอินอยู่” เท่านั้น
 */
router.get('/me', async (req, res, next) => {
  try {
    const userId = req.user?.id;
    const owner = await prisma.owner.findUnique({
      where: { userId }, // ต้องมี unique index ที่ owner.userId
      select: ownerSelect,
    });
    if (!owner) return res.status(404).json({ message: 'Owner profile not found' });
    return res.json(owner);
  } catch (e) {
    next(e);
  }
});

/**
 * PATCH /owners/me
 * - อัปเดตเฉพาะฟิลด์ที่อนุญาต
 * - อ้างอิง userId จาก JWT (ห้ามส่ง userId/role มาด้วย)
 */
router.patch('/me', async (req, res, next) => {
  try {
    const userId = req.user?.id;

    // validate
    const parsed = patchSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ message: 'Validation error', issues: parsed.error.issues });
    }

    // ป้องกัน mass assignment: อนุญาตเฉพาะฟิลด์ใน patchSchema เท่านั้น
    const data = parsed.data;

    // อัปเดตด้วย userId (ต้อง ensure ว่า owner.userId เป็น UNIQUE)
    const updated = await prisma.owner.update({
      where: { userId },
      data,
      select: ownerSelect,
    });

    return res.json(updated);
  } catch (e) {
    // ถ้ายังไม่มีแถว owner สำหรับ user นี้ อาจเลือก upsert ได้:
    // if (e.code === 'P2025') {...}
    next(e);
  }
});

export default router;
