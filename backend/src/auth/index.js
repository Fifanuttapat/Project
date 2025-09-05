// src/auth/index.js
import { Router } from "express";
import bcrypt from "bcryptjs";
import { prisma } from "../prisma.js";
import { z } from "zod";
import { validate } from "../utils/validate.js";
import { issueSessionTokens, rotateRefreshToken, revokeByRefreshToken } from "./jwt.js";

const router = Router();

const loginSchema = { body: z.object({ email: z.string().email(), password: z.string().min(6) }) };
const refreshSchema = { body: z.object({ refreshToken: z.string().min(10) }) };
const logoutSchema = refreshSchema;

function getDeviceId(req) {
  return (req.header("X-Device-Id") ?? "").trim();
}

router.post("/login", validate(loginSchema), async (req, res) => {
  const { email, password } = req.body;
  const deviceId = getDeviceId(req);
  if (!deviceId) return res.status(400).json({ message: "Missing device id" });

  const user = await prisma.user.findUnique({ where: { email } });
  if (!user || !(await bcrypt.compare(password, user.passwordHash))) {
    return res.status(401).json({ message: "Invalid credentials" });
  }
  if (user.deletedAt || user.status === "DELETED") {
    return res.status(403).json({ message: "Account disabled" });
  }

  const { accessToken, refreshToken } = await issueSessionTokens({
    user,
    deviceId,
    ip: req.ip,
    userAgent: req.get("user-agent"),
  });

  return res.json({ accessToken, refreshToken });
});

router.post("/refresh", validate(refreshSchema), async (req, res) => {
  const deviceId = getDeviceId(req);
  if (!deviceId) return res.status(400).json({ message: "Missing device id" });

  try {
    const { accessToken, refreshToken } = await rotateRefreshToken({
      refreshToken: req.body.refreshToken,
      deviceId,
      ip: req.ip,
      userAgent: req.get("user-agent"),
    });
    return res.json({ accessToken, refreshToken });
  } catch {
    return res.status(401).json({ message: "Invalid refresh token" });
  }
});

router.post("/logout", validate(logoutSchema), async (req, res) => {
  try {
    await revokeByRefreshToken(req.body.refreshToken);
  } catch {}
  return res.json({ ok: true });
});

export default router;
