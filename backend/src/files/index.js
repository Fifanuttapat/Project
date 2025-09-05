// src/files/index.js
import { Router } from "express";
import multer from "multer";
import sharp from "sharp";
import crypto from "node:crypto";
import net from "node:net";
import { S3Client, PutObjectCommand } from "@aws-sdk/client-s3";
import fs from "node:fs";
import path from "node:path";
import { prisma } from "../prisma.js";
import { requireAuth } from "../auth/middleware.js";
import { AuditAction, AuditStatus, AuditSeverity } from "@prisma/client";

const MAX_SIZE = Number(process.env.MAX_AVATAR_SIZE_BYTES ?? 5 * 1024 * 1024);
const ALLOW_MIME = new Set(["image/jpeg", "image/png", "image/webp", "image/heic", "image/heif"]);

const storage = multer.memoryStorage();
const upload = multer({
  storage,
  limits: { fileSize: MAX_SIZE },
  fileFilter: (_req, file, cb) => {
    if (ALLOW_MIME.has(file.mimetype)) cb(null, true);
    else cb(new Error("Unsupported file type"));
  },
});

function sha256(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

function parseCache(v) {
  if (typeof v !== "string") return Number(v ?? 0);
  if (v.endsWith("d")) return Number(v.slice(0, -1)) * 24 * 60 * 60;
  if (v.endsWith("h")) return Number(v.slice(0, -1)) * 60 * 60;
  if (v.endsWith("m")) return Number(v.slice(0, -1)) * 60;
  return Number(v);
}

async function clamScan(buf) {
  const host = process.env.CLAMAV_HOST;
  const port = Number(process.env.CLAMAV_PORT || 3310);
  const timeoutMs = Number(process.env.MALWARE_SCAN_TIMEOUT_MS || 15000);
  if (!host) return { status: "SKIP", signature: null };

  return new Promise((resolve) => {
    const socket = new net.Socket();
    let timer;
    let done = false;
    const finish = (res) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      try { socket.destroy(); } catch {}
      resolve(res);
    };

    socket.connect(port, host, () => {
      socket.write("zINSTREAM\0");
      // send chunks with length prefix (big-endian)
      const CHUNK = 64 * 1024;
      for (let i = 0; i < buf.length; i += CHUNK) {
        const chunk = buf.subarray(i, Math.min(i + CHUNK, buf.length));
        const len = Buffer.alloc(4);
        len.writeUInt32BE(chunk.length, 0);
        socket.write(len);
        socket.write(chunk);
      }
      const zero = Buffer.alloc(4);
      zero.writeUInt32BE(0, 0);
      socket.write(zero);
    });

    let response = "";
    socket.on("data", (d) => (response += d.toString("utf8")));
    socket.on("error", () => finish({ status: "ERROR", signature: null }));
    socket.on("close", () => {
      // Example: stream: OK\n  or  stream: Eicar-Test-Signature FOUND\n
      const line = response.trim();
      if (/.*\bFOUND\b/i.test(line)) {
        const sig = (line.split(":")[1] || "").replace(/\bFOUND\b/i, "").trim() || "UNKNOWN";
        finish({ status: "INFECTED", signature: sig });
      } else if (/.*\bOK\b/i.test(line)) {
        finish({ status: "CLEAN", signature: null });
      } else {
        finish({ status: "ERROR", signature: null });
      }
    });

    timer = setTimeout(() => finish({ status: "ERROR", signature: null }), timeoutMs);
  });
}

function getS3Client() {
  if (!process.env.S3_BUCKET) return null;
  return new S3Client({
    region: process.env.S3_REGION ?? "auto",
    endpoint: process.env.S3_ENDPOINT,
    forcePathStyle: Boolean(process.env.S3_ENDPOINT),
    credentials:
      process.env.S3_ACCESS_KEY_ID && process.env.S3_SECRET_ACCESS_KEY
        ? { accessKeyId: process.env.S3_ACCESS_KEY_ID, secretAccessKey: process.env.S3_SECRET_ACCESS_KEY }
        : undefined,
  });
}

function randomKey(userId) {
  const ymd = new Date().toISOString().slice(0, 10);
  return `users/${userId}/${ymd}/${crypto.randomUUID()}.webp`;
}

const router = Router();

router.post("/avatar", requireAuth, upload.single("file"), async (req, res) => {
  try {
    if (!req.file) return res.status(400).json({ message: "No file" });

    const userId = Number(req.user?.id ?? req?.ctx?.user?.id);
    if (!Number.isFinite(userId)) return res.status(401).json({ message: "Unauthorized" });

    try {
      await req.audit?.({
        action: AuditAction.MEDIA_UPLOAD_START,
        status: AuditStatus.SUCCESS,
        severity: AuditSeverity.LOW,
        resource: { type: "media", id: "avatar", targetUserId: userId },
        meta: { mimetype: req.file.mimetype, size: req.file.size },
      });
    } catch {}

    const processed = await sharp(req.file.buffer, { failOn: "none" })
      .rotate()
      .withMetadata({ orientation: undefined })
      .resize({ width: 2048, height: 2048, fit: "inside", withoutEnlargement: true })
      .toFormat("webp", { quality: 88 })
      .toBuffer();

    const meta = await sharp(processed).metadata();
    const { status: scanStatus, signature } = await clamScan(processed);

    if (scanStatus === "INFECTED") {
      try {
        await req.audit?.({
          action: AuditAction.MEDIA_UPLOAD_VIRUS_BLOCK,
          status: AuditStatus.DENY,
          severity: AuditSeverity.HIGH,
          resource: { type: "media", id: "avatar", targetUserId: userId },
          meta: { signature },
        });
      } catch {}
      return res.status(400).json({ message: "Malware detected" });
    }

    const hash = sha256(processed);
    const key = randomKey(userId);
    let url = null;

    const s3 = getS3Client();
    if (s3) {
      await s3.send(
        new PutObjectCommand({
          Bucket: process.env.S3_BUCKET,
          Key: key,
          Body: processed,
          ContentType: "image/webp",
          CacheControl: `public, max-age=${parseCache(process.env.UPLOADS_CACHE_MAXAGE ?? "7d")}`,
        })
      );
      const publicBase = process.env.S3_PUBLIC_BASE;
      url = publicBase ? `${publicBase.replace(/\/$/, "")}/${key}` : null;
    } else {
      const root = path.resolve(process.cwd(), "uploads");
      const fullPath = path.join(root, key);
      await fs.promises.mkdir(path.dirname(fullPath), { recursive: true });
      await fs.promises.writeFile(fullPath, processed);
      url = `/uploads/${key}`;
    }

    const asset = await prisma.mediaAsset.create({
      data: {
        userId,
        key,
        bucket: process.env.S3_BUCKET ?? null,
        region: process.env.S3_REGION ?? null,
        mimeType: "image/webp",
        sizeBytes: processed.length,
        sha256: hash,
        width: meta.width ?? null,
        height: meta.height ?? null,
        exifStripped: true,
        scanStatus: scanStatus === "ERROR" ? "ERROR" : scanStatus, // PENDING/CLEAN/INFECTED/ERROR (we use CLEAN|ERROR|SKIP->CLEAN)
        scanSignature: signature,
      },
    });

    try {
      await req.audit?.({
        action: AuditAction.MEDIA_UPLOAD_COMPLETE,
        status: AuditStatus.SUCCESS,
        severity: AuditSeverity.LOW,
        resource: { type: "media", id: String(asset.id), targetUserId: userId },
        meta: { key, bytes: processed.length, width: meta.width, height: meta.height, sha256: hash },
      });
    } catch {}

    return res.json({ id: asset.id, key, url, width: meta.width, height: meta.height });
  } catch (err) {
    try {
      await req.audit?.({
        action: AuditAction.MEDIA_UPLOAD_COMPLETE,
        status: AuditStatus.FAILURE,
        severity: AuditSeverity.MEDIUM,
        resource: { type: "media", id: "avatar" },
        meta: { reason: "exception" },
      });
    } catch {}
    return res.status(500).json({ message: "Server error" });
  }
});

export default router;
