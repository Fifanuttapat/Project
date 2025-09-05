// backend/src/server.js
import "dotenv/config";
import http from "node:http";
import express from "express";
import cors from "cors";
import helmet from "helmet";
import rateLimit from "express-rate-limit";
import pinoHttp from "pino-http";
import fs from "node:fs";
import path from "node:path";

import { Server } from "socket.io";
import Redis from "ioredis";
import { createAdapter } from "@socket.io/redis-adapter";
import { setupSocketAuth } from "./socket/auth.js";

import logger from "./logger.js";
import { prisma } from "./prisma.js";
import { requireAuth } from "./auth/middleware.js";
import { requireVerified } from "./auth/requireVerified.js";
import { startEmailTokenCleanup } from "./jobs/cleanupEmailTokens.js";
import { startDeleteExpiredAccounts } from "./jobs/deleteExpiredAccounts.js";
import { startPasswordResetCleanup } from "./jobs/cleanupPasswordResetTokens.js";
import { startPrivacyCleanup } from "./jobs/cleanupPrivacy.js";
import { mountDocs } from "./docs.js";

import authRoutes from "./auth/routes.js";
import passwordRoutes from "./auth/password.routes.js";
import mfaRoutes from "./auth/mfa.routes.js";
import usersRoutes from "./users/routes.js";
import userSessionsRoutes from "./users/sessions.routes.js";
import userSettingsRoutes from "./users/settings.routes.js";
import ownersRoutes from "./owners/owners.routes.js";
import petsRoutes from "./pets/pets.routes.js";
import feedRoutes from "./feed.routes.js";
import privacyRoutes from "./privacy/privacy.routes.js";
import filesRouter from "./files/index.js";
import mediaRoutes from "./media.routes.js"; // ✅ เพิ่ม media upload (MIME/EXIF/AV)

import { requireAdmin } from "./audit/index.js";

const app = express();
const PORT = Number(process.env.PORT ?? 3001);
const AUDIT_BASE = process.env.AUDIT_API_URL || `http://localhost:${process.env.AUDIT_PORT || 3011}`;

const parseOrigins = (v) =>
  (v ?? "http://localhost:5173")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);

app.all("/__ping", (_req, res) => res.json({ ok: true, sig: "EV-v10" }));
app.all("/auth/email/verify/_echo", (_req, res) => res.json({ ok: true, note: "server-debug-echo" }));

app.use(pinoHttp({ logger }));
app.set("trust proxy", Number(process.env.TRUST_PROXY ?? 1));
app.disable("x-powered-by");
app.use(
  helmet({
    contentSecurityPolicy: false,
    crossOriginResourcePolicy: { policy: "cross-origin" },
  })
);
app.use(express.json({ limit: "1mb" }));
app.use(express.urlencoded({ extended: true }));
app.use(cors({ origin: parseOrigins(process.env.CORS_ORIGIN), credentials: true }));

const UPLOADS_DIR = path.join(process.cwd(), "uploads");
try {
  fs.mkdirSync(UPLOADS_DIR, { recursive: true });
} catch {}
app.use(
  "/uploads",
  express.static(UPLOADS_DIR, {
    maxAge: process.env.UPLOADS_CACHE_MAXAGE ?? "7d",
    etag: true,
    lastModified: true,
    index: false,
    fallthrough: false,
  })
);

mountDocs(app);

const RATE_LIMIT_ENABLED = process.env.NODE_ENV !== "test" && process.env.RATE_LIMIT_ENABLED !== "0";
let lookupLimiter = (req, res, next) => next();
let authLimiter = (req, res, next) => next();
let accountDeleteLimiter = (req, res, next) => next();
let exportRequestLimiter = (req, res, next) => next();
let mediaLimiter = (req, res, next) => next();

if (RATE_LIMIT_ENABLED) {
  app.use(
    rateLimit({
      validate: false,
      windowMs: Number(process.env.RATE_LIMIT_WINDOW_MS ?? 60_000),
      max: Number(process.env.RATE_LIMIT_MAX ?? 120),
      standardHeaders: true,
      legacyHeaders: false,
    })
  );
  const loginLimiter = rateLimit({
    validate: false,
    windowMs: Number(process.env.LOGIN_RATE_LIMIT_WINDOW_MS ?? 60_000),
    max: Number(process.env.LOGIN_RATE_LIMIT_MAX ?? 5),
    standardHeaders: true,
    legacyHeaders: false,
    message: { message: "Too many login attempts, please try again later." },
  });
  const refreshLimiter = rateLimit({
    validate: false,
    windowMs: Number(process.env.REFRESH_RATE_LIMIT_WINDOW_MS ?? 60_000),
    max: Number(process.env.REFRESH_RATE_LIMIT_MAX ?? 30),
    standardHeaders: true,
    legacyHeaders: false,
  });
  authLimiter = rateLimit({
    validate: false,
    windowMs: Number(process.env.AUTH_RATE_LIMIT_WINDOW_MS ?? 60_000),
    max: Number(process.env.AUTH_RATE_LIMIT_MAX ?? 20),
    standardHeaders: true,
    legacyHeaders: false,
  });
  lookupLimiter = rateLimit({
    validate: false,
    windowMs: Number(process.env.OWNERS_LOOKUP_WINDOW_MS ?? 60_000),
    max: Number(process.env.OWNERS_LOOKUP_MAX ?? 30),
    standardHeaders: true,
    legacyHeaders: false,
  });
  accountDeleteLimiter = rateLimit({
    validate: false,
    windowMs: Number(process.env.ACCOUNT_DELETE_RATE_LIMIT_WINDOW_MS ?? 60_000),
    max: Number(process.env.ACCOUNT_DELETE_RATE_LIMIT_MAX ?? 3),
    standardHeaders: true,
    legacyHeaders: false,
    message: { message: "Too many account deletion requests, please try again later." },
  });
  exportRequestLimiter = rateLimit({
    validate: false,
    windowMs: Number(process.env.EXPORT_RATE_LIMIT_WINDOW_MS ?? 604_800_000),
    max: Number(process.env.EXPORT_RATE_LIMIT_MAX ?? 1),
    standardHeaders: true,
    legacyHeaders: false,
    message: { message: "Too many export requests, please try again later." },
    keyGenerator: (req) => `export:${req.user?.id ?? "-"}:${req.ip}`,
  });
  mediaLimiter = rateLimit({
    validate: false,
    windowMs: Number(process.env.MEDIA_RATE_LIMIT_WINDOW_MS ?? 60_000),
    max: Number(process.env.MEDIA_RATE_LIMIT_MAX ?? 20),
    standardHeaders: true,
    legacyHeaders: false,
    message: { message: "Too many media requests, please try again later." },
  });

  app.use("/auth/login", loginLimiter);
  app.use("/auth/refresh", refreshLimiter);
  app.use("/privacy/account-delete", accountDeleteLimiter);
  app.use("/privacy/account-delete/cancel", accountDeleteLimiter);
  app.use("/privacy/data-export/request", exportRequestLimiter);
}

app.use("/auth", authLimiter, authRoutes);
app.use("/auth", authLimiter, passwordRoutes);
app.use("/auth/mfa", authLimiter, mfaRoutes);

app.get("/", (_req, res) => res.json({ message: "API is running 🚀" }));
app.get("/health", async (_req, res) => {
  try {
    await prisma.$queryRaw`SELECT 1`;
    res.json({ ok: true, db: true });
  } catch {
    res.status(500).json({ ok: false, db: false });
  }
});
app.get("/ready", async (_req, res) => {
  try {
    await prisma.$queryRaw`SELECT 1`;
    res.json({ ok: true });
  } catch {
    res.status(503).json({ ok: false });
  }
});

app.use("/users", requireAuth, usersRoutes);
app.use("/users/sessions", requireAuth, userSessionsRoutes);
app.use("/users/settings", requireAuth, userSettingsRoutes);

app.use("/owners/lookup", lookupLimiter);
app.use("/owners", requireAuth, requireVerified, ownersRoutes);
app.use("/pets", requireAuth, requireVerified, petsRoutes);
app.use("/feed", requireAuth, feedRoutes);

app.use("/privacy", requireAuth, privacyRoutes);
app.use("/files", filesRouter);

// ✅ เมาท์สื่อให้ปลอดภัย: rate limit + ต้องล็อกอิน
app.use("/media", mediaLimiter, requireAuth, mediaRoutes);

async function proxyAudit(req, res, endpoint) {
  try {
    const url = new URL(endpoint, AUDIT_BASE);
    for (const [k, v] of Object.entries(req.query || {})) {
      url.searchParams.set(k, String(v));
    }
    const r = await fetch(url, { method: "GET" });
    const data = await r.json().catch(() => ({}));
    res.status(r.status).json(data);
  } catch (e) {
    res.status(502).json({ message: "Bad Gateway (audit)", error: String(e) });
  }
}

app.get("/admin/audit-logs", requireAuth, requireAdmin, async (req, res) => {
  await proxyAudit(req, res, "/admin/audit-logs");
});
app.get("/admin/audit-logs/by-user", requireAuth, requireAdmin, async (req, res) => {
  await proxyAudit(req, res, "/admin/audit-logs/by-user");
});

function getLayerPath(layer) {
  const src = layer?.regexp?.source || "";
  const m1 = src.match(/^\^\\\/(.+?)\\\/\?\(\?=\\\/\|\$\)/);
  if (m1 && m1[1]) return "/" + m1[1].replace(/\\\//g, "/");
  const m2 = src.match(/^\^\\\/(.+?)\(\?:\\\/\)\?\$\//);
  if (m2 && m2[1]) return "/" + m2[1].replace(/\\\//g, "/");
  const m3 = src.match(/^\^\\\/(.+?)\(\?:\(\?=\\\/\|\$\)\)\?\$\//);
  if (m3 && m3[1]) return "/" + m3[1].replace(/\\\//g, "/");
  return "";
}
function listEndpointsFromApp(stack, base = "") {
  const out = [];
  for (const layer of stack || []) {
    if (layer.route) {
      const methods = Object.keys(layer.route.methods || {}).map((m) => m.toUpperCase());
      out.push({ method: methods.join(",") || "ALL", path: base + layer.route.path });
      continue;
    }
    const child =
      layer.handle?.stack ||
      layer.handle?.router?.stack ||
      layer.route?.stack ||
      [];
    if (Array.isArray(child) && child.length) {
      const seg = getLayerPath(layer);
      out.push(...listEndpointsFromApp(child, base + seg));
    }
  }
  return out;
}
function listEndpointsFromRouter(router, base = "") {
  const out = [];
  const stack = router?.stack || router?.router?.stack || [];
  for (const layer of stack) {
    if (layer.route) {
      const paths = Array.isArray(layer.route.path) ? layer.route.path : [layer.route.path];
      const methods = Object.keys(layer.route.methods || {}).map((m) => m.toUpperCase());
      for (const p of paths) out.push({ method: methods.join(",") || "ALL", path: base + (p?.startsWith("/") ? p : `/${p}`) });
      continue;
    }
    const child = layer.handle?.stack || layer.handle?.router?.stack || [];
    const seg = getLayerPath(layer);
    if (Array.isArray(child) && child.length) {
      out.push(...listEndpointsFromRouter({ stack: child }, base + seg));
    }
  }
  return out;
}
function dumpRoutesSafe(appInstance) {
  try {
    const fromApp = listEndpointsFromApp(appInstance?._router?.stack ?? [], "");
    const known = [];
    known.push(...listEndpointsFromRouter(authRoutes, "/auth"));
    known.push(...listEndpointsFromRouter(passwordRoutes, "/auth"));
    known.push(...listEndpointsFromRouter(mfaRoutes, "/auth/mfa"));
    known.push(...listEndpointsFromRouter(usersRoutes, "/users"));
    known.push(...listEndpointsFromRouter(userSessionsRoutes, "/users/sessions"));
    known.push(...listEndpointsFromRouter(userSettingsRoutes, "/users/settings"));
    known.push(...listEndpointsFromRouter(ownersRoutes, "/owners"));
    known.push(...listEndpointsFromRouter(petsRoutes, "/pets"));
    known.push(...listEndpointsFromRouter(feedRoutes, "/feed"));
    known.push(...listEndpointsFromRouter(privacyRoutes, "/privacy"));
    known.push(...listEndpointsFromRouter(filesRouter, "/files"));
    known.push(...listEndpointsFromRouter(mediaRoutes, "/media")); // ✅ แสดงเส้นทาง /media ใน dump
    const manual = [
      { method: "ALL", path: "/__ping" },
      { method: "ALL", path: "/auth/email/verify/_echo" },
      { method: "GET", path: "/" },
      { method: "GET", path: "/health" },
      { method: "GET", path: "/ready" },
      { method: "GET", path: "/__routes" },
      { method: "GET", path: "/uploads/*" },
      { method: "GET", path: "/admin/audit-logs" },
      { method: "GET", path: "/admin/audit-logs/by-user" },
    ];
    const all = [...fromApp, ...known, ...manual];
    const uniq = [];
    const seen = new Set();
    for (const r of all) {
      const k = `${r.method}|${r.path}`;
      if (!seen.has(k) && r.path) {
        seen.add(k);
        uniq.push(r);
      }
    }
    const lines = uniq.map((r) => `${(r.method || "ALL").padEnd(10)} ${r.path || "/"}`);
    logger.info({ routes: lines }, "ROUTE_DUMP");
  } catch (err) {
    logger.warn({ err }, "dumpRoutesSafe failed; skipping");
  }
}
app.get("/__routes", (_req, res) => {
  try {
    const fromApp = listEndpointsFromApp(app._router?.stack ?? [], "");
    const known = [];
    known.push(...listEndpointsFromRouter(authRoutes, "/auth"));
    known.push(...listEndpointsFromRouter(passwordRoutes, "/auth"));
    known.push(...listEndpointsFromRouter(mfaRoutes, "/auth/mfa"));
    known.push(...listEndpointsFromRouter(usersRoutes, "/users"));
    known.push(...listEndpointsFromRouter(userSessionsRoutes, "/users/sessions"));
    known.push(...listEndpointsFromRouter(userSettingsRoutes, "/users/settings"));
    known.push(...listEndpointsFromRouter(ownersRoutes, "/owners"));
    known.push(...listEndpointsFromRouter(petsRoutes, "/pets"));
    known.push(...listEndpointsFromRouter(feedRoutes, "/feed"));
    known.push(...listEndpointsFromRouter(privacyRoutes, "/privacy"));
    known.push(...listEndpointsFromRouter(filesRouter, "/files"));
    known.push(...listEndpointsFromRouter(mediaRoutes, "/media")); // ✅ แสดงใน /__routes
    const manual = [
      { method: "ALL", path: "/__ping" },
      { method: "ALL", path: "/auth/email/verify/_echo" },
      { method: "GET", path: "/" },
      { method: "GET", path: "/health" },
      { method: "GET", path: "/ready" },
      { method: "GET", path: "/__routes" },
      { method: "GET", path: "/uploads/*" },
      { method: "GET", path: "/admin/audit-logs" },
      { method: "GET", path: "/admin/audit-logs/by-user" },
    ];
    const all = [...fromApp, ...known, ...manual];
    const uniq = [];
    const seen = new Set();
    for (const r of all) {
      const k = `${r.method}|${r.path}`;
      if (!seen.has(k) && r.path) {
        seen.add(k);
        uniq.push(r);
      }
    }
    res.json({ routes: uniq });
  } catch (e) {
    res.json({ routes: [], error: String(e) });
  }
});

app.use((req, res) => res.status(404).json({ message: "Not found" }));
app.use((err, _req, res, _next) => {
  logger.error({ err }, "Unhandled error");
  res.status(500).json({ message: "Server error" });
});

export default app;

if (process.env.NODE_ENV !== "test") {
  let stopCleanupEmail;
  let stopDeleteJob;
  let stopPwdResetCleanup;
  let stopPrivacyCleanup;

  const server = http.createServer(app);

  const redisUrl = process.env.SOCKET_REDIS_URL ?? process.env.REDIS_URL ?? "redis://localhost:6379";
  const pubClient = new Redis(redisUrl);
  const subClient = pubClient.duplicate();

  const io = new Server(server, {
    path: process.env.SOCKET_IO_PATH || "/socket.io",
    cors: { origin: parseOrigins(process.env.SOCKET_IO_CORS_ORIGIN ?? process.env.CORS_ORIGIN), credentials: true },
  });
  io.adapter(createAdapter(pubClient, subClient));
  setupSocketAuth(io);

  server.listen(PORT, () => {
    logger.info({ port: PORT }, `✅ Server listening on http://localhost:${PORT}`);
    if (process.env.NODE_ENV !== "production") {
      dumpRoutesSafe(app);
    }
    stopCleanupEmail = startEmailTokenCleanup(logger);
    stopDeleteJob = startDeleteExpiredAccounts(logger);
    stopPwdResetCleanup = startPasswordResetCleanup(logger);
    stopPrivacyCleanup = startPrivacyCleanup(logger);
  });

  async function shutdown(sig) {
    logger.warn({ sig }, "Shutting down...");
    try {
      if (stopCleanupEmail) stopCleanupEmail();
    } catch {}
    try {
      if (stopDeleteJob) stopDeleteJob();
    } catch {}
    try {
      if (stopPwdResetCleanup) stopPwdResetCleanup();
    } catch {}
    try {
      if (stopPrivacyCleanup) stopPrivacyCleanup();
    } catch {}
    try {
      await io.close();
    } catch {}
    try {
      await pubClient.quit();
      await subClient.quit();
    } catch {}
    server.close(async () => {
      try {
        await prisma.$disconnect();
      } catch {}
      process.exit(0);
    });
  }
  process.on("SIGINT", () => shutdown("SIGINT"));
  process.on("SIGTERM", () => shutdown("SIGTERM"));
}
