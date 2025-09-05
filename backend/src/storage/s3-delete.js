import { S3Client, DeleteObjectsCommand } from '@aws-sdk/client-s3';

const s3 = new S3Client({
  region: process.env.S3_REGION ?? 'auto',
  endpoint: process.env.S3_ENDPOINT || undefined,
  forcePathStyle: !!process.env.S3_ENDPOINT,
});

const Bucket = process.env.S3_BUCKET;

export async function s3DeleteUserObjects(keys) {
  if (!Array.isArray(keys) || keys.length === 0) return;
  const unique = [...new Set(keys.filter(Boolean))];
  const batchSize = 1000;
  for (let i = 0; i < unique.length; i += batchSize) {
    const Objects = unique.slice(i, i + batchSize).map((Key) => ({ Key }));
    await s3.send(new DeleteObjectsCommand({ Bucket, Delete: { Objects, Quiet: true } }));
  }
}
