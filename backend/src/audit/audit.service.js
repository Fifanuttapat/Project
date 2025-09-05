import crypto from "node:crypto";
import { prisma } from "../prisma.js";
import { AuditStatus, AuditSeverity, ActorType } from "@prisma/client";

function sha256(s) {
  return crypto.createHash("sha256").update(s).digest("hex");
}

async function getPrevHash(runner) {
  const prev = await runner.auditLog.findFirst({
    orderBy: { id: "desc" },
    select: { hash: true },
  });
  return prev?.hash ?? null;
}

export async function writeAuditLog(input, runner = prisma) {
  const ts = input.ts ?? new Date();
  const actor = {
    type: input.actor?.type ?? ActorType.SYSTEM,
    userId: input.actor?.userId ?? null,
    sessionId: input.actor?.sessionId ?? null,
    deviceId: input.actor?.deviceId ?? null,
    ip: input.actor?.ip ?? null,
    userAgent: input.actor?.userAgent ?? null,
  };
  const resource = {
    type: input.resource?.type ?? null,
    id: input.resource?.id ?? null,
    targetUserId: input.resource?.targetUserId ?? null,
  };

  const toHash = {
    ts,
    actorType: actor.type,
    actorUserId: actor.userId,
    sessionId: actor.sessionId,
    deviceId: actor.deviceId,
    ip: actor.ip,
    userAgent: actor.userAgent,
    action: input.action,
    status: input.status ?? AuditStatus.SUCCESS,
    severity: input.severity ?? AuditSeverity.LOW,
    message: input.message ?? null,
    resourceType: resource.type,
    resourceId: resource.id,
    targetUserId: resource.targetUserId,
    reqId: input.reqId ?? null,
    meta: input.meta ?? null,
  };

  const prevHash = await getPrevHash(runner);
  const hash = sha256(JSON.stringify({ prevHash, ...toHash }));

  return runner.auditLog.create({
    data: {
      ts,
      action: toHash.action,
      status: toHash.status,
      severity: toHash.severity,
      message: toHash.message,
      actorType: toHash.actorType,
      actorUserId: toHash.actorUserId,
      sessionId: toHash.sessionId,
      deviceId: toHash.deviceId,
      ip: toHash.ip,
      userAgent: toHash.userAgent,
      resourceType: toHash.resourceType,
      resourceId: toHash.resourceId,
      targetUserId: toHash.targetUserId,
      reqId: toHash.reqId,
      meta: toHash.meta,
      prevHash,
      hash,
    },
  });
}

export async function computeDailyRoot(day) {
  const start = new Date(Date.UTC(day.getUTCFullYear(), day.getUTCMonth(), day.getUTCDate(), 0, 0, 0, 0));
  const end = new Date(Date.UTC(day.getUTCFullYear(), day.getUTCMonth(), day.getUTCDate(), 23, 59, 59, 999));

  const logs = await prisma.auditLog.findMany({
    where: { ts: { gte: start, lte: end } },
    orderBy: { id: "asc" },
    select: { id: true, hash: true },
  });

  if (logs.length === 0) return null;

  const root = sha256(logs.map((l) => `${l.id}:${l.hash}`).join("|"));
  const firstId = logs[0].id;
  const lastId = logs[logs.length - 1].id;

  await prisma.auditRoot.upsert({
    where: { day: start },
    create: { day: start, firstLogId: firstId, lastLogId: lastId, rootHash: root },
    update: { firstLogId: firstId, lastLogId: lastId, rootHash: root },
  });

  return { root, firstId, lastId };
}
