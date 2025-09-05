// src/utils/storage.js
import fs from 'fs';
import path from 'path';
import { PassThrough } from 'stream';

const S3_ENDPOINT = process.env.S3_ENDPOINT || '';
const S3_REGION = process.env.S3_REGION || 'auto';
const S3_PUBLIC_BASE = (process.env.S3_PUBLIC_BASE || '').replace(/\/+$/, '');
const ACCESS_KEY_ID = process.env.S3_ACCESS_KEY_ID || process.env.S3_KEY || '';
const SECRET_ACCESS_KEY = process.env.S3_SECRET_ACCESS_KEY || process.env.S3_SECRET || '';
const BUCKET = process.env.STORAGE_BUCKET || process.env.S3_BUCKET || '';

const useLocal = !S3_ENDPOINT || !BUCKET;
const UPLOADS_DIR = path.join(process.cwd(), 'uploads');

let s3Client = null;
let GetObjectCommand, PutObjectCommand, DeleteObjectCommand, Upload, getSignedUrl;

async function ensureS3() {
  if (s3Client) return s3Client;
  const { S3Client, GetObjectCommand: GOC, PutObjectCommand: POC, DeleteObjectCommand: DOC } =
    await import('@aws-sdk/client-s3');
  const { Upload: UPL } = await import('@aws-sdk/lib-storage');
  const { getSignedUrl: GSU } = await import('@aws-sdk/s3-request-presigner');

  GetObjectCommand = GOC;
  PutObjectCommand = POC;
  DeleteObjectCommand = DOC;
  Upload = UPL;
  getSignedUrl = GSU;

  s3Client = new S3Client({
    region: S3_REGION,
    endpoint: S3_ENDPOINT,
    forcePathStyle: true,
    credentials: { accessKeyId: ACCESS_KEY_ID, secretAccessKey: SECRET_ACCESS_KEY },
  });
  return s3Client;
}

export function uploadStream(Key) {
  if (useLocal) {
    const filePath = path.join(UPLOADS_DIR, Key);
    fs.mkdirSync(path.dirname(filePath), { recursive: true });
    const pass = new PassThrough();
    let size = 0;
    pass.on('data', (c) => { size += c.length; });
    const out = fs.createWriteStream(filePath);
    pass.pipe(out);
    const completedSize = new Promise((resolve) => out.on('close', () => resolve(size)));
    return { stream: pass, completedSize };
  }

  const pass = new PassThrough();
  let total = 0;

  (async () => {
    const s3 = await ensureS3();
    const uploader = new Upload({
      client: s3,
      params: { Bucket: BUCKET, Key, Body: pass },
      queueSize: 4,
      partSize: 5 * 1024 * 1024,
      leavePartsOnError: false,
    });
    uploader.on('httpUploadProgress', (p) => {
      if (typeof p.loaded === 'number') total = p.loaded;
    });
    try { await uploader.done(); } catch {}
  })();

  const completedSize = Promise.resolve().then(() => total);
  return { stream: pass, completedSize };
}

export async function signStorageUrl(Key, seconds = 300) {
  if (useLocal) return `/uploads/${Key}`;
  if (S3_PUBLIC_BASE) return `${S3_PUBLIC_BASE}/${Key}`;
  const s3 = await ensureS3();
  const cmd = new GetObjectCommand({ Bucket: BUCKET, Key });
  return getSignedUrl(s3, cmd, { expiresIn: seconds });
}

export async function signPutUrl(Key, seconds = 300, contentType = 'application/octet-stream') {
  if (useLocal) return `/uploads/${Key}`;
  const s3 = await ensureS3();
  const cmd = new PutObjectCommand({ Bucket: BUCKET, Key, ContentType: contentType });
  return getSignedUrl(s3, cmd, { expiresIn: seconds });
}

export async function deleteObject(Key) {
  if (useLocal) {
    const filePath = path.join(UPLOADS_DIR, Key);
    try { await fs.promises.unlink(filePath); } catch {}
    return;
  }
  const s3 = await ensureS3();
  await s3.send(new DeleteObjectCommand({ Bucket: BUCKET, Key }));
}

export default { uploadStream, signStorageUrl, signPutUrl, deleteObject };
