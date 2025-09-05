import { v4 as uuid } from "uuid";
import { writeAuditLog } from "./audit.service.js";
import { ActorType } from "@prisma/client";

export function auditContext() {
  return async (req, _res, next) => {
    req.reqId = req.headers["x-request-id"]?.toString() || uuid();
    const actor = {
      type: req.user ? ActorType.USER : ActorType.SYSTEM,
      userId: req.user?.id ?? null,
      sessionId: req.sessionId ?? null,
      deviceId: req.headers["x-device-id"]?.toString() ?? null,
      ip: (req.headers["x-forwarded-for"] || "").toString().split(",")[0]?.trim() || req.socket.remoteAddress || null,
      userAgent: req.headers["user-agent"] || null,
    };
    req.audit = async (e) => {
      await writeAuditLog({
        ...e,
        reqId: req.reqId,
        actor: { ...actor, ...(e.actor || {}) },
      });
    };
    next();
  };
}
