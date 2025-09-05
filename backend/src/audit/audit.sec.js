// src/audit/audit.sec.js
import { prisma } from "../prisma.js";

function hasAdminFromToken(user) {
  if (!user) return false;
  if (user.role === "ADMIN") return true;
  if (user.isAdmin === true) return true;
  if (Array.isArray(user.permissions) && (user.permissions.includes("ADMIN") || user.permissions.includes("AUDIT_READ"))) return true;
  if (Array.isArray(user.scopes) && (user.scopes.includes("admin") || user.scopes.includes("audit.read"))) return true;
  return false;
}

function getAdminSecretFromReq(req) {
  const h = req.headers || {};
  const direct =
    h["x-admin-secret"] ||
    h["x-admin-key"] ||
    (typeof req.query?.adminSecret === "string" ? req.query.adminSecret : undefined) ||
    (typeof req.query?.secret === "string" ? req.query.secret : undefined);
  if (direct) return String(direct).trim();

  const auth = typeof h.authorization === "string" ? h.authorization.trim() : "";
  const m = auth.match(/^(?:Bearer|Admin)\s+(.+)$/i);
  return m ? m[1].trim() : "";
}

export async function requireAdmin(req, res, next) {
  try {
    if (process.env.NODE_ENV !== "production" && process.env.AUDIT_DEV_OPEN === "1") return next();

    const incomingSecret = getAdminSecretFromReq(req);
    const expectedSecret = (process.env.AUDIT_ADMIN_SECRET || "").trim();
    if (incomingSecret && expectedSecret && incomingSecret === expectedSecret) {
      return next();
    }

    const u = req.user;
    if (!u) return res.status(401).json({ message: "unauthorized" });

    if (hasAdminFromToken(u)) return next();

    const userId = Number(u.id ?? u.sub);
    if (!Number.isInteger(userId)) return res.status(403).json({ message: "forbidden" });

    const dbu = await prisma.user.findUnique({
      where: { id: userId },
      select: { role: true },
    });

    if (dbu?.role === "ADMIN") return next();

    return res.status(403).json({ message: "forbidden" });
  } catch {
    return res.status(403).json({ message: "forbidden" });
  }
}
