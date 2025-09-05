// src/audit/audit.routes.js
import express from "express";
import { z } from "zod";
import { requireAdmin } from "./audit.sec.js";
import { auditPrisma } from "./prisma.audit.js";

const router = express.Router();

router.get("/", requireAdmin, async (req, res) => {
  try {
    const schema = z.object({
      q: z.string().trim().optional(),
      action: z.string().trim().optional(),
      actorUserId: z.coerce.number().int().optional(),
      targetUserId: z.coerce.number().int().optional(),
      ip: z.string().trim().optional(),
      from: z.coerce.date().optional(),
      to: z.coerce.date().optional(),
      page: z.coerce.number().int().min(1).default(1),
      pageSize: z.coerce.number().int().min(1).max(200).default(50),
    });

    const p = schema.parse(req.query);

    const where = {};
    if (p.action) where.action = p.action;
    if (p.actorUserId) where.actorUserId = p.actorUserId;
    if (p.targetUserId) where.targetUserId = p.targetUserId;
    if (p.ip) where.ip = p.ip;

    if (p.from || p.to) {
      const ts = {};
      if (p.from) ts.gte = p.from;
      if (p.to) ts.lte = p.to;
      where.ts = ts;
    }

    if (p.q) {
      where.OR = [
        { action:   { contains: p.q, mode: "insensitive" } },
        { ua:       { contains: p.q, mode: "insensitive" } },
        { tenantId: { contains: p.q, mode: "insensitive" } },
        { reqId:    { contains: p.q, mode: "insensitive" } },
      ];
    }

    const skip = (p.page - 1) * p.pageSize;

    const [items, total] = await Promise.all([
      auditPrisma.auditLog.findMany({
        where,
        orderBy: { ts: "desc" },
        skip,
        take: p.pageSize,
      }),
      auditPrisma.auditLog.count({ where }),
    ]);

    res.json({ items, total, page: p.page, pageSize: p.pageSize });
  } catch (err) {
    if (err?.name === "ZodError") {
      return res.status(400).json({ message: "Bad request", issues: err.issues });
    }
    res.status(500).json({ message: "Server error" });
  }
});

function parseUserIdFromReq(req) {
  const raw = (req.params.userId ?? req.query.userId ?? "").toString().trim();
  const m = raw.match(/^\d+$/);
  return m ? Number(m[0]) : NaN;
}

function buildUserWhere(userId) {
  return {
    OR: [
      { actorUserId: userId },
      { targetUserId: userId },
    ],
  };
}

async function handleByUser(req, res) {
  try {
    const userId = parseUserIdFromReq(req);

    const baseParsed = z
      .object({
        userId: z.number().int().positive(),
        limit: z.coerce.number().int().min(1).max(500).default(50),
      })
      .safeParse({
        userId,
        limit: req.query.limit,
      });

    if (!baseParsed.success) {
      return res.status(400).json({ message: "Bad request", issues: baseParsed.error.issues });
    }

    let cursorId = undefined;
    if (req.query.cursor !== undefined) {
      const s = String(req.query.cursor).trim();
      if (!/^\d+$/.test(s)) {
        return res.status(400).json({ message: "Bad request", issues: [{ path: ["cursor"], message: "cursor must be numeric id" }] });
      }
      cursorId = BigInt(s);
    }

    const { userId: uid, limit } = baseParsed.data;

    const items = await auditPrisma.auditLog.findMany({
      where: buildUserWhere(uid),
      orderBy: { ts: "desc" },
      take: limit,
      ...(cursorId ? { cursor: { id: cursorId }, skip: 1 } : {}),
    });

    res.json({ items });
  } catch (err) {
    if (err?.name === "ZodError") {
      return res.status(400).json({ message: "Bad request", issues: err.issues });
    }
    res.status(500).json({ message: "Server error" });
  }
}

router.get("/by-user/:userId", requireAdmin, handleByUser);
router.get("/by-user", requireAdmin, handleByUser);

export default router;
