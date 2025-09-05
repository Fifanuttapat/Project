// src/media.routes.js
import express from "express";
import multer from "multer";
import { fileTypeFromBuffer } from "file-type";
import sharp from "sharp";
import crypto from "crypto";
import NodeClam from "clamscan";
import { S3Client, PutObjectCommand } from "@aws-sdk/client-s3";
import { z } from "zod";

const router = express.Router();
const mem = multer({ storage: multer.memoryStorage() });

const cfg = {
  allowMime: (process.env.ALLOW_MIME || "image/jpeg,image/png,image/webp").split(","),
  maxBytes: Number(process.env.UPLOAD_MAX_BYTES || 5 * 1024 * 1024),
  bucket: process.env.S3_BUCKET,
};

const s3 = new S3Client({
  region: process.env.S3_REGION,
  endpoint: process.env.S3_ENDPOINT, // ตัดทิ้งถ้าใช้ AWS แท้
  forcePathStyle: !!process.env.S3_ENDPOINT,
  credentials: {
    accessKeyId: process.env.S3_ACCESS_KEY_ID,
    secretAccessKey: process.env.S3_SECRET_ACCESS_KEY,
  },
});

const zQuery = z.object({
  folder: z.string().trim().default("images"), // /media/upload?folder=avatars
});

let clam;
async function getClam() {
  if (clam) return clam;
  const Clam = await new NodeClam().init({
    removeInfected: false,
    clamdscan: { host: process.env.CLAMAV_HOST || "127.0.0.1", port: Number(process.env.CLAMAV_PORT || 3310) },
  });
  clam = Clam;
  return clam;
}

// -- Helper: ตรวจ & สแกน & ล้าง EXIF --
async function sanitizeImage(buffer) {
  // 1) ตรวจขนาด
  if (buffer.length > cfg.maxBytes) {
    const mb = (cfg.maxBytes / (1024 * 1024)).toFixed(1);
    throw new Error(`File too large. Max ${mb} MB`);
  }

  // 2) ตรวจ magic bytes (อย่าเชื่อ mimetype จาก client)
  const ft = await fileTypeFromBuffer(buffer);
  if (!ft || !cfg.allowMime.includes(ft.mime)) {
    throw new Error(`Unsupported file type: ${ft?.mime || "unknown"}`);
  }

  // 3) สแกนไวรัส (clamd)
  const Clam = await getClam();
  const { isInfected, viruses } = await Clam.scanBuffer(buffer);
  if (isInfected) {
    throw new Error(`Infected file: ${viruses?.join(", ") || "malware detected"}`);
  }

  // 4) Strip EXIF + บีบอัด: แปลงตามชนิดเดิม (ไม่ใส่ withMetadata = ตัด metadata ออก)
  let out;
  if (ft.mime === "image/jpeg") {
    out = await sharp(buffer).rotate().jpeg({ quality: 85, mozjpeg: true }).toBuffer();
  } else if (ft.mime === "image/png") {
    out = await sharp(buffer).png({ compressionLevel: 9 }).toBuffer();
  } else if (ft.mime === "image/webp") {
    out = await sharp(buffer).webp({ quality: 85 }).toBuffer();
  } else {
    // เผื่ออนาคต เพิ่ม HEIC → JPEG ถ้า libvips รองรับ
    throw new Error(`Conversion not implemented for ${ft.mime}`);
  }

  // 5) คำนวณแฮชไว้ dedup / ตรวจซ้ำ
  const sha256 = crypto.createHash("sha256").update(out).digest("hex");

  // 6) อ่านขนาดภาพสุดท้าย
  const meta = await sharp(out).metadata();
  return { buffer: out, mime: ft.mime, ext: ft.ext, sha256, width: meta.width || null, height: meta.height || null };
}

router.post("/upload", mem.single("file"), async (req, res) => {
  try {
    const q = zQuery.parse(req.query);
    if (!req.file || !req.file.buffer) throw new Error("No file provided");

    // sanitize
    const clean = await sanitizeImage(req.file.buffer);

    // ชื่อไฟล์ปลอดภัย
    const now = Date.now();
    const key = `${q.folder}/${clean.sha256.slice(0, 12)}-${now}.${clean.ext}`;

    // อัปโหลดไป S3 (ตั้งเป็น private แล้วค่อยแจก signed URL ที่ endpoint อื่น)
    await s3.send(
      new PutObjectCommand({
        Bucket: cfg.bucket,
        Key: key,
        Body: clean.buffer,
        ContentType: clean.mime,
        ACL: "private",
      })
    );

    // TODO: บันทึก DB (Prisma) ถ้าต้องการ
    // await prisma.asset.create({...})

    return res.json({
      ok: true,
      key,
      mime: clean.mime,
      bytes: clean.buffer.length,
      sha256: clean.sha256,
      width: clean.width,
      height: clean.height,
    });
  } catch (err) {
    return res.status(400).json({ ok: false, error: String(err.message || err) });
  }
});

export default router;
