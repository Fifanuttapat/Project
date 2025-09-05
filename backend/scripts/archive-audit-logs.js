import fs from "node:fs";
import path from "node:path";
import { prisma } from "../src/prisma.js";
import { S3Client, PutObjectCommand } from "@aws-sdk/client-s3";

const DAYS = Number(process.env.ARCHIVE_OLDER_THAN_DAYS ?? "365");
const BUCKET = process.env.AUDIT_ARCHIVE_BUCKET;
const PREFIX = process.env.AUDIT_ARCHIVE_PREFIX ?? "audit-logs";
const REGION = process.env.AUDIT_ARCHIVE_REGION ?? "auto";

if (!BUCKET) {
  console.error("Missing AUDIT_ARCHIVE_BUCKET env");
  process.exit(1);
}

const s3 = new S3Client({ region: REGION });

async function main() {
  const cutoff = new Date(Date.now() - DAYS * 864e5);
  const batchSize = 5000;
  let lastId = 0;
  const tmp = path.join(process.cwd(), `audit-${Date.now()}.ndjson`);
  const ws = fs.createWriteStream(tmp, { flags: "a" });

  for (;;) {
    const rows = await prisma.auditLog.findMany({
      where: { createdAt: { lt: cutoff }, id: { gt: lastId } },
      orderBy: { id: "asc" },
      take: batchSize,
    });
    if (rows.length === 0) break;
    for (const r of rows) ws.write(JSON.stringify(r) + "\n");
    lastId = rows[rows.length - 1].id;
  }

  ws.end();
  await new Promise((r) => ws.on("close", r));

  const key = `${PREFIX}/${new Date().toISOString().slice(0, 10)}/${path.basename(tmp)}`;
  await s3.send(new PutObjectCommand({
    Bucket: BUCKET,
    Key: key,
    Body: fs.createReadStream(tmp),
    ContentType: "application/x-ndjson",
  }));

  await prisma.auditLog.deleteMany({ where: { createdAt: { lt: cutoff } } });
  fs.unlinkSync(tmp);
}

main().then(() => process.exit(0)).catch((e) => { console.error(e); process.exit(1); });
