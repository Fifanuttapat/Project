// backend/src/pets/pets.routes.js (ESM)
import { Router } from 'express';
import { prisma } from '../prisma.js';
import { z } from 'zod';

// ✅ สำหรับอัปโหลด/ประมวลผลไฟล์
import multer from 'multer';
import sharp from 'sharp';
import path from 'path';
import { promises as fs } from 'fs';

// ฟิลด์ที่ “เปิดเผย” ผ่าน API
const petSelect = {
  id: true,
  userId: true, // ถ้าไม่อยากเผยก็ถอดได้
  name: true,
  species: true,
  breed: true,
  gender: true,
  birthdate: true,
  bio: true,
  avatarUrl: true,
  createdAt: true,
  updatedAt: true,
};

// สคีมา validate
const createSchema = z.object({
  name: z.string().trim().min(1).max(80),
  species: z.string().trim().min(1).max(40), // หรือ z.enum(['DOG','CAT',...])
  breed: z.string().trim().max(80).optional(),
  gender: z.enum(['MALE', 'FEMALE', 'UNKNOWN']).optional(),
  birthdate: z.coerce.date().optional(), // รับทั้ง string/date
  bio: z.string().trim().max(500).optional(),
  avatarUrl: z.string().url().max(500).optional(), // อาจมาจาก endpoint อัปโหลดไฟล์
});
const patchSchema = createSchema.partial();

const listQuerySchema = z.object({
  cursor: z.coerce.number().int().positive().optional(), // สำหรับ keyset pagination
  limit: z.coerce.number().int().min(1).max(50).default(20),
});

const idParamSchema = z.object({
  id: z.coerce.number().int().positive(),
});

// helper: แปลง req.user -> userId:number แบบชัวร์
function getUserId(req) {
  const raw = req.user?.id ?? req.user?.sub;
  const userId = Number(raw);
  return Number.isFinite(userId) ? userId : null;
}

// Helper: โหลด pet และตรวจเจ้าของ (IDOR guard)
async function loadAndAuthorizePet(petId, userId) {
  const pet = await prisma.pet.findUnique({
    where: { id: petId },
    select: petSelect,
  });
  if (!pet || pet.userId !== userId) {
    // ซ่อนว่าไอดีมีอยู่แต่เป็นของคนอื่น
    return { status: 404, error: { message: 'Pet not found' } };
  }
  return { pet };
}

/* ---------- Upload config ---------- */
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: Number(process.env.MAX_AVATAR_SIZE_BYTES ?? 5 * 1024 * 1024) }, // 5MB
});
const ALLOWED_MIMES = new Set(['image/jpeg', 'image/png', 'image/webp', 'image/avif']);

const router = Router();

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
 *     Pet:
 *       type: object
 *       properties:
 *         id: { type: integer }
 *         userId: { type: integer }
 *         name: { type: string }
 *         species: { type: string }
 *         breed: { type: string, nullable: true }
 *         gender: { type: string, enum: [MALE, FEMALE, UNKNOWN], nullable: true }
 *         birthdate: { type: string, format: date-time, nullable: true }
 *         bio: { type: string, nullable: true }
 *         avatarUrl: { type: string, format: uri, nullable: true }
 *         createdAt: { type: string, format: date-time }
 *         updatedAt: { type: string, format: date-time }
 *     PetsList:
 *       type: object
 *       properties:
 *         items:
 *           type: array
 *           items: { $ref: '#/components/schemas/Pet' }
 *         nextCursor:
 *           type: integer
 *           nullable: true
 */

/**
 * @openapi
 * /pets:
 *   post:
 *     tags: [Pets]
 *     summary: สร้างสัตว์เลี้ยงของผู้ใช้ที่ล็อกอิน
 *     security:
 *       - bearerAuth: []
 *     requestBody:
 *       required: true
 *       content:
 *         application/json:
 *           schema:
 *             type: object
 *             required: [name, species]
 *             properties:
 *               name: { type: string, maxLength: 80 }
 *               species: { type: string, maxLength: 40 }
 *               breed: { type: string, nullable: true }
 *               gender: { type: string, enum: [MALE, FEMALE, UNKNOWN], nullable: true }
 *               birthdate: { type: string, format: date-time, nullable: true }
 *               bio: { type: string, maxLength: 500, nullable: true }
 *               avatarUrl: { type: string, format: uri, nullable: true }
 *           example:
 *             name: "Snowy"
 *             species: "Dog"
 *             gender: "MALE"
 *     responses:
 *       201:
 *         description: Created
 *         content:
 *           application/json:
 *             schema: { $ref: '#/components/schemas/Pet' }
 *       400:
 *         description: Validation error
 *         content:
 *           application/json:
 *             schema: { $ref: '#/components/schemas/ErrorResponse' }
 *       401:
 *         description: Unauthorized
 *       409:
 *         description: Duplicate name per user (ถ้าเปิดกฎ unique ชื่อใน schema)
 *         content:
 *           application/json:
 *             schema: { $ref: '#/components/schemas/ErrorResponse' }
 */
router.post('/', async (req, res, next) => {
  try {
    const userId = getUserId(req);
    if (!userId) return res.status(401).json({ message: 'Unauthorized' });

    const parsed = createSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ message: 'Validation error', issues: parsed.error.issues });
    }
    const d = parsed.data;

    const created = await prisma.pet.create({
      data: {
        userId,
        name: d.name,
        species: d.species,
        breed: d.breed ?? null,
        gender: d.gender ?? null,
        birthdate: d.birthdate ?? null,
        bio: d.bio ?? null,
        avatarUrl: d.avatarUrl ?? null,
      },
      select: petSelect,
    });

    return res.status(201).json(created);
  } catch (e) {
    // ชื่อซ้ำต่อผู้ใช้ (ถ้าตั้ง @@unique([userId, name]) ใน schema)
    if (e?.code === 'P2002') {
      return res.status(409).json({ message: 'Pet name already exists for this user' });
    }
    next(e);
  }
});

/**
 * @openapi
 * /pets:
 *   get:
 *     tags: [Pets]
 *     summary: ดูรายการสัตว์เลี้ยงของผู้ใช้ (รองรับ cursor pagination)
 *     security:
 *       - bearerAuth: []
 *     parameters:
 *       - in: query
 *         name: limit
 *         schema: { type: integer, minimum: 1, maximum: 50, default: 20 }
 *       - in: query
 *         name: cursor
 *         schema: { type: integer, minimum: 1 }
 *         description: ถ้ามี จะดึงข้อมูลถัดจาก id ที่กำหนด (keyset pagination)
 *     responses:
 *       200:
 *         description: OK
 *         content:
 *           application/json:
 *             schema: { $ref: '#/components/schemas/PetsList' }
 *       400:
 *         description: Validation error
 *         content:
 *           application/json:
 *             schema: { $ref: '#/components/schemas/ErrorResponse' }
 *       401:
 *         description: Unauthorized
 */
router.get('/', async (req, res, next) => {
  try {
    const userId = getUserId(req);
    if (!userId) return res.status(401).json({ message: 'Unauthorized' });

    const q = listQuerySchema.safeParse(req.query);
    if (!q.success) {
      return res.status(400).json({ message: 'Validation error', issues: q.error.issues });
    }
    const { limit, cursor } = q.data;

    const items = await prisma.pet.findMany({
      where: { userId },
      select: petSelect,
      orderBy: { id: 'asc' }, // ใช้ id keyset
      ...(cursor ? { cursor: { id: cursor }, skip: 1 } : {}),
      take: limit,
    });

    const nextCursor = items.length === limit ? items[items.length - 1].id : null;
    return res.json({ items, nextCursor });
  } catch (e) {
    next(e);
  }
});

/**
 * @openapi
 * /pets/{id}:
 *   get:
 *     tags: [Pets]
 *     summary: ดูสัตว์เลี้ยงตัวเดียว (ต้องเป็นของผู้ใช้เอง)
 *     security:
 *       - bearerAuth: []
 *     parameters:
 *       - in: path
 *         name: id
 *         required: true
 *         schema: { type: integer, minimum: 1 }
 *     responses:
 *       200:
 *         description: OK
 *         content:
 *           application/json:
 *             schema: { $ref: '#/components/schemas/Pet' }
 *       400:
 *         description: Invalid id
 *         content:
 *           application/json:
 *             schema: { $ref: '#/components/schemas/ErrorResponse' }
 *       401:
 *         description: Unauthorized
 *       404:
 *         description: Pet not found (รวมกรณีไม่ใช่ของผู้ใช้)
 */
router.get('/:id', async (req, res, next) => {
  try {
    const userId = getUserId(req);
    if (!userId) return res.status(401).json({ message: 'Unauthorized' });

    const idParse = idParamSchema.safeParse(req.params);
    if (!idParse.success) return res.status(400).json({ message: 'Invalid pet id' });
    const petId = idParse.data.id;

    const { pet, status, error } = await loadAndAuthorizePet(petId, userId);
    if (!pet) return res.status(status).json(error);

    return res.json(pet);
  } catch (e) {
    next(e);
  }
});

/**
 * @openapi
 * /pets/{id}:
 *   patch:
 *     tags: [Pets]
 *     summary: แก้ไขข้อมูลสัตว์เลี้ยง (ต้องเป็นของผู้ใช้เอง)
 *     security:
 *       - bearerAuth: []
 *     parameters:
 *       - in: path
 *         name: id
 *         required: true
 *         schema: { type: integer, minimum: 1 }
 *     requestBody:
 *       required: true
 *       content:
 *         application/json:
 *           schema:
 *             type: object
 *             properties:
 *               name: { type: string }
 *               species: { type: string }
 *               breed: { type: string, nullable: true }
 *               gender: { type: string, enum: [MALE, FEMALE, UNKNOWN], nullable: true }
 *               birthdate: { type: string, format: date-time, nullable: true }
 *               bio: { type: string, nullable: true }
 *               avatarUrl: { type: string, format: uri, nullable: true }
 *           example:
 *             bio: "ชอบขนมมาก"
 *     responses:
 *       200:
 *         description: Updated
 *         content:
 *           application/json:
 *             schema: { $ref: '#/components/schemas/Pet' }
 *       400:
 *         description: Validation error / Invalid id
 *         content:
 *           application/json:
 *             schema: { $ref: '#/components/schemas/ErrorResponse' }
 *       401:
 *         description: Unauthorized
 *       404:
 *         description: Pet not found (รวมกรณีไม่ใช่ของผู้ใช้)
 *       409:
 *         description: Duplicate name per user
 */
router.patch('/:id', async (req, res, next) => {
  try {
    const userId = getUserId(req);
    if (!userId) return res.status(401).json({ message: 'Unauthorized' });

    const idParse = idParamSchema.safeParse(req.params);
    if (!idParse.success) return res.status(400).json({ message: 'Invalid pet id' });
    const petId = idParse.data.id;

    const parsed = patchSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ message: 'Validation error', issues: parsed.error.issues });
    }

    // ตรวจสิทธิ์ก่อน
    const auth = await loadAndAuthorizePet(petId, userId);
    if (!auth.pet) return res.status(auth.status).json(auth.error);

    const updated = await prisma.pet.update({
      where: { id: petId },
      data: parsed.data, // partial: Prisma จะไม่แตะฟิลด์ที่ undefined
      select: petSelect,
    });
    return res.json(updated);
  } catch (e) {
    if (e?.code === 'P2002') {
      return res.status(409).json({ message: 'Pet name already exists for this user' });
    }
    next(e);
  }
});

/**
 * @openapi
 * /pets/{id}:
 *   delete:
 *     tags: [Pets]
 *     summary: ลบสัตว์เลี้ยง (ต้องเป็นของผู้ใช้เอง)
 *     security:
 *       - bearerAuth: []
 *     parameters:
 *       - in: path
 *         name: id
 *         required: true
 *         schema: { type: integer, minimum: 1 }
 *     responses:
 *       204:
 *         description: No Content
 *       400:
 *         description: Invalid id
 *         content:
 *           application/json:
 *             schema: { $ref: '#/components/schemas/ErrorResponse' }
 *       401:
 *         description: Unauthorized
 *       404:
 *         description: Pet not found (รวมกรณีไม่ใช่ของผู้ใช้)
 */
router.delete('/:id', async (req, res, next) => {
  try {
    const userId = getUserId(req);
    if (!userId) return res.status(401).json({ message: 'Unauthorized' });

    const idParse = idParamSchema.safeParse(req.params);
    if (!idParse.success) return res.status(400).json({ message: 'Invalid pet id' });
    const petId = idParse.data.id;

    const auth = await loadAndAuthorizePet(petId, userId);
    if (!auth.pet) return res.status(auth.status).json(auth.error);

    await prisma.pet.delete({ where: { id: petId } });
    return res.status(204).send();
  } catch (e) {
    next(e);
  }
});

/**
 * @openapi
 * /pets/{id}/avatar:
 *   post:
 *     tags: [Pets]
 *     summary: อัปโหลดรูป avatar ของสัตว์เลี้ยง (ต้องเป็นของผู้ใช้เอง)
 *     security:
 *       - bearerAuth: []
 *     parameters:
 *       - in: path
 *         name: id
 *         required: true
 *         schema: { type: integer, minimum: 1 }
 *     requestBody:
 *       required: true
 *       content:
 *         multipart/form-data:
 *           schema:
 *             type: object
 *             required: [file]
 *             properties:
 *               file:
 *                 type: string
 *                 format: binary
 *           encoding:
 *             file:
 *               contentType: image/jpeg, image/png, image/webp, image/avif
 *     responses:
 *       201:
 *         description: Uploaded
 *         content:
 *           application/json:
 *             schema:
 *               type: object
 *               properties:
 *                 avatarUrl:
 *                   type: string
 *                   format: uri
 *       400:
 *         description: Missing/invalid file or Invalid id
 *         content:
 *           application/json:
 *             schema: { $ref: '#/components/schemas/ErrorResponse' }
 *       401:
 *         description: Unauthorized
 *       404:
 *         description: Pet not found
 */
router.post('/:id/avatar', upload.single('file'), async (req, res, next) => {
  try {
    const userId = getUserId(req);
    if (!userId) return res.status(401).json({ message: 'Unauthorized' });

    const idParse = idParamSchema.safeParse(req.params);
    if (!idParse.success) return res.status(400).json({ message: 'Invalid pet id' });
    const petId = idParse.data.id;

    const { pet, status, error } = await loadAndAuthorizePet(petId, userId);
    if (!pet) return res.status(status).json(error);

    if (!req.file) return res.status(400).json({ message: 'Missing file field "file"' });
    const { buffer, mimetype } = req.file;

    if (!ALLOWED_MIMES.has(mimetype)) {
      return res.status(400).json({ message: 'Unsupported file type' });
    }

    // TODO: ถ้าต่อ ClamAV ให้สแกนตรงนี้ก่อน

    // ย่อ/หมุนตาม EXIF, แปลง WebP, ตัด EXIF
    const processed = await sharp(buffer, { failOn: 'none' })
      .rotate()
      .resize(1024, 1024, { fit: 'inside', withoutEnlargement: true })
      .webp({ quality: 82 })
      .toBuffer();

    // เซฟไฟล์โลคอล: uploads/pets/<userId>/pet-<id>-<ts>.webp
    const dir = path.join(process.cwd(), 'uploads', 'pets', String(userId));
    await fs.mkdir(dir, { recursive: true });
    const filename = `pet-${petId}-${Date.now()}.webp`;
    await fs.writeFile(path.join(dir, filename), processed);

    // สร้าง public URL
    const base =
      (process.env.S3_PUBLIC_BASE && process.env.S3_PUBLIC_BASE.replace(/\/$/, '')) ||
      (process.env.API_BASE_URL && process.env.API_BASE_URL.replace(/\/$/, '')) ||
      `http://localhost:${process.env.PORT || 3000}`;
    const avatarUrl = `${base}/uploads/pets/${userId}/${filename}`;

    await prisma.pet.update({
      where: { id: petId },
      data: { avatarUrl },
    });

    return res.status(201).json({ avatarUrl });
  } catch (e) {
    next(e);
  }
});

export default router;
