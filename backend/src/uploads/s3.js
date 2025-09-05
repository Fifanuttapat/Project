import { S3Client, PutObjectCommand } from '@aws-sdk/client-s3';

export const s3 = new S3Client({
  region: process.env.S3_REGION,
  endpoint: process.env.S3_ENDPOINT,     // รองรับ S3-compatible
  forcePathStyle: true,                   // ส่วนมากต้องเปิดกับ MinIO/compatible
  credentials: {
    accessKeyId: process.env.S3_ACCESS_KEY_ID,
    secretAccessKey: process.env.S3_SECRET_ACCESS_KEY,
  },
});

export async function uploadBuffer({ Bucket, Key, Body, ContentType }) {
  await s3.send(new PutObjectCommand({ Bucket, Key, Body, ContentType }));
  // สมมุติเปิด public-read หรือ reverse proxy เสิร์ฟสาธารณะเอง
  const base = process.env.S3_PUBLIC_BASE || `${process.env.S3_ENDPOINT.replace(/\/+$/,'')}/${Bucket}`;
  return `${base}/${Key}`;
}
