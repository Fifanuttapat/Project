// backend/src/owners/owners.routes.js (ESM)
import { Router } from 'express';
import { prisma } from '../prisma.js';
import { z } from 'zod';

/**
 * @openapi
 * components:
 *   securitySchemes:
 *     bearerAuth:
 *       type: http
 *       scheme: bearer
 *       bearerFormat: JWT
 *   schemas:
 *     ErrorResponse:
 *       type: object
 *       properties:
 *         message: { type: string }
 *         issues:
 *           type: array
 *           items: { type: object }
 *     PetSummary:
 *       type: object
 *       properties:
 *         id: { type: integer }
 *         petCode: { type: string, pattern: '^\\d{6}$' }
 *         name: { type: string }
 *         species: { type: string }
 *         avatarUrl: { type: string, format: uri, nullable: true }
 *         createdAt: { type: string, format: date-time }
 *         updatedAt: { type: string, format: date-time }
 *     Owner:
 *       type: object
 *       properties:
 *         id: { type: integer }
 *         ownerCode: { type: string, pattern: '^\\d{6}$', nullable: true }
 *         userId: { type: integer }
 *         displayName: { type: string, nullable: true }
 *         phone: { type: string, nullable: true }
 *         bio: { type: string, nullable: true }
 *         lat: { type: number, nullable: true }
 *         lon: { type: number, nullable: true }
 *         preferences:
 *           type: object
 *           nullable: true
 *           additionalProperties: true
 *         createdAt: { type: string, format: date-time }
 *         updatedAt: { type: string, format: date-time }
 *     OwnerWithPets:
 *       allOf:
 *         - $ref: '#/components/schemas/Owner'
 *         - type: object
 *           properties:
 *             pets:
 *               type: array
 *               items: { $ref: '#/components/schemas/PetSummary' }
 *     OwnerPublic:
 *       type: object
 *       properties:
 *         id: { type: integer }
 *         ownerCode: { type: string, pattern: '^\\d{6}$' }
 *         displayName: { type: string, nullable: true }
 *         createdAt: { type: string, format: date-time }
 */

// ฟิลด์ที่เปิดเผยผ่าน API (ลด PII)
const ownerSelect = {
  id: true,
  ownerCode: true, // ✅ เลขบัตรเจ้าของ 6 หลัก
  userId: true,
  displayName: true,
  phone: true,
  bio: true,
  lat: true,
  lon: true,
  preferences: true,
  createdAt: true,
  updatedAt: true,
};

// ฟิลด์สัตว์เลี้ยงที่จะแสดงใต้โปรไฟล์เจ้าของ
const petSummarySelect = {
  id: true,
  petCode: true,     // ✅ เลขบัตรสัตว์ 6 หลัก
  name: true,
  species: true,
  avatarUrl: true,
  createdAt: true,
  updatedAt: true,
};

// สคีมาสำหรับ PATCH /owners/me
const patchSchema = z.object({
  displayName: z.string().min(1).max(80).optional(),
  phone: z.string().min(6).max(30).optional(),
  bio: z.string().max(500).optional(),
  lat: z.coerce.number().gte(-90).lte(90).optional(),   // 👈 รับ "13.75" ได้
  lon: z.coerce.number().gte(-180).lte(180).optional(), // 👈 รับ "100.49" ได้
  preferences: z
    .object({
      gender: z.enum(['MALE', 'FEMALE', 'ANY']).optional(),
      breeds: z.array(z.string()).max(50).optional(),
      radiusKm: z.coerce.number().min(1).max(200).optional(),
    })
    .partial()
    .optional(),
});

// สคีมาสำหรับ /owners/lookup/:code
const codeSchema = z.object({
  code: z.string().regex(/^\d{6}$/),
});

// helper: แปลง req.user -> userId:number แบบชัวร์
function getUserId(req) {
  const raw = req.user?.id ?? req.user?.sub;
  const userId = Number(raw);
  return Number.isFinite(userId) ? userId : null;
}

const router = Router();

/**
 * @openapi
 * /owners/me:
 *   get:
 *     tags: [Owners]
 *     summary: ดึงโปรไฟล์เจ้าของของผู้ใช้ที่ล็อกอิน (รวมรายชื่อสัตว์เลี้ยงของตน)
 *     security:
 *       - bearerAuth: []
 *     responses:
 *       200:
 *         description: OK
 *         content:
 *           application/json:
 *             schema: { $ref: '#/components/schemas/OwnerWithPets' }
 *       401:
 *         description: Unauthorized
 *       404:
 *         description: Owner profile not found
 */
router.get('/me', async (req, res, next) => {
  try {
    const userId = getUserId(req);
    if (!userId) return res.status(401).json({ message: 'Unauthorized' });

    const owner = await prisma.owner.findUnique({
      where: { userId },
      select: ownerSelect,
    });
    if (!owner) return res.status(404).json({ message: 'Owner profile not found' });

    // แนบสัตว์เลี้ยงของตนเอง พร้อม petCode
    const pets = await prisma.pet.findMany({
      where: { userId },
      select: petSummarySelect,
      orderBy: { id: 'asc' },
    });

    return res.json({ ...owner, pets });
  } catch (e) {
    next(e);
  }
});

/**
 * @openapi
 * /owners/me:
 *   patch:
 *     tags: [Owners]
 *     summary: อัปเดตโปรไฟล์เจ้าของ (เฉพาะฟิลด์ที่อนุญาต) และคืนค่าพร้อมรายชื่อสัตว์เลี้ยง
 *     security:
 *       - bearerAuth: []
 *     requestBody:
 *       required: true
 *       content:
 *         application/json:
 *           schema:
 *             type: object
 *             properties:
 *               displayName: { type: string, maxLength: 80 }
 *               phone: { type: string, maxLength: 30 }
 *               bio: { type: string, maxLength: 500 }
 *               lat: { type: number, minimum: -90, maximum: 90 }
 *               lon: { type: number, minimum: -180, maximum: 180 }
 *               preferences:
 *                 type: object
 *                 properties:
 *                   gender: { type: string, enum: [MALE, FEMALE, ANY] }
 *                   breeds:
 *                     type: array
 *                     items: { type: string }
 *                     maxItems: 50
 *                   radiusKm: { type: number, minimum: 1, maximum: 200 }
 *     responses:
 *       200:
 *         description: Updated
 *         content:
 *           application/json:
 *             schema: { $ref: '#/components/schemas/OwnerWithPets' }
 *       201:
 *         description: Created (กรณียังไม่มี owner record มาก่อน)
 *         content:
 *           application/json:
 *             schema: { $ref: '#/components/schemas/OwnerWithPets' }
 *       400:
 *         description: Validation error
 *         content:
 *           application/json:
 *             schema: { $ref: '#/components/schemas/ErrorResponse' }
 *       401:
 *         description: Unauthorized
 */
router.patch('/me', async (req, res, next) => {
  try {
    const userId = getUserId(req);
    if (!userId) return res.status(401).json({ message: 'Unauthorized' });

    const parsed = patchSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ message: 'Validation error', issues: parsed.error.issues });
    }

    const updated = await prisma.owner.update({
      where: { userId },
      data: parsed.data, // partial: Prisma จะไม่แตะฟิลด์ที่ undefined
      select: ownerSelect,
    });

    const pets = await prisma.pet.findMany({
      where: { userId },
      select: petSummarySelect,
      orderBy: { id: 'asc' },
    });

    return res.json({ ...updated, pets });
  } catch (e) {
    // ถ้ายังไม่มี owner row ให้สร้างใหม่จากข้อมูลที่ผ่าน Zod แล้ว
    if (e?.code === 'P2025') {
      try {
        const userId = getUserId(req);
        const created = await prisma.owner.create({
          data: { userId, ...patchSchema.parse(req.body) },
          select: ownerSelect,
        });

        const pets = await prisma.pet.findMany({
          where: { userId },
          select: petSummarySelect,
          orderBy: { id: 'asc' },
        });

        // สร้างใหม่ → 201 Created
        return res.status(201).json({ ...created, pets });
      } catch (inner) {
        return next(inner);
      }
    }
    next(e);
  }
});

/**
 * @openapi
 * /owners/lookup/{code}:
 *   get:
 *     tags: [Owners]
 *     summary: ค้นหาเจ้าของด้วยรหัส 6 หลัก (ต้องล็อกอิน)
 *     security:
 *       - bearerAuth: []
 *     parameters:
 *       - in: path
 *         name: code
 *         required: true
 *         schema:
 *           type: string
 *           pattern: '^\\d{6}$'
 *         description: เลขบัตรเจ้าของ 6 หลัก
 *     responses:
 *       200:
 *         description: OK
 *         content:
 *           application/json:
 *             schema: { $ref: '#/components/schemas/OwnerPublic' }
 *       400:
 *         description: Invalid owner code
 *       401:
 *         description: Unauthorized
 *       404:
 *         description: Owner not found
 *       429:
 *         description: Too Many Requests (ถ้าโดน rate-limit)
 */
router.get('/lookup/:code', async (req, res, next) => {
  try {
    const parsed = codeSchema.safeParse({ code: req.params.code });
    if (!parsed.success) {
      return res.status(400).json({ message: 'Invalid owner code' });
    }

    const owner = await prisma.owner.findUnique({
      where: { ownerCode: parsed.data.code },
      select: {
        id: true,
        ownerCode: true,
        displayName: true,
        createdAt: true,
      },
    });

    if (!owner) return res.status(404).json({ message: 'Owner not found' });
    return res.json(owner);
  } catch (e) {
    next(e);
  }
});

export default router;
