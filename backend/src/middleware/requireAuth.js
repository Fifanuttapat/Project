// Build request context + helper for audit actor (pure JS)

import { randomUUID } from "node:crypto";
import { ActorType } from "@prisma/client";
import { getUserId, getSessionId } from "./auth.js";
export { requireAuth } from "./auth.js";

function getIp(req) {
  const xf = req.headers["x-forwarded-for"];
  let ip =
    Array.isArray(xf) ? xf[0] :
    (typeof xf === "string" ? xf.split(",")[0] : undefined);

  if (!ip) {
    ip = req.ip || req.connection?.remoteAddress || req.socket?.remoteAddress;
  }
  return ip ? String(ip).trim() : undefined;
}

export function getReqContext(req, res) {
  if (req.ctx) return req.ctx;

  const reqId =
    (typeof req.headers["x-request-id"] === "string" && req.headers["x-request-id"]) ||
    randomUUID();
  if (res && !res.getHeader?.("X-Request-Id")) {
    res.setHeader("X-Request-Id", reqId);
  }

  const deviceId =
    typeof req.headers["x-device-id"] === "string" ? req.headers["x-device-id"] : undefined;
  const userAgent =
    typeof req.headers["user-agent"] === "string"
      ? req.headers["user-agent"].slice(0, 1024)
      : undefined;
  const ip = getIp(req);

  const ctx = {
    reqId,
    ip,
    userAgent,
    deviceId,
    actor: {
      type: ActorType.SYSTEM,
      userId: null,
      sessionId: null,
      deviceId,
      ip,
      userAgent,
    },
  };

  req.ctx = ctx;
  return ctx;
}

export function auditActorFromReq(req, res) {
  const ctx = req.ctx || getReqContext(req, res);
  const userId = getUserId(req, res);

  return {
    type: userId != null ? ActorType.USER : ActorType.SYSTEM,
    userId,
    sessionId: getSessionId(req, res),
    deviceId: ctx.deviceId,
    ip: ctx.ip,
    userAgent: ctx.userAgent,
  };
}
