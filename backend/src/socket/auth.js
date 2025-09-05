// src/socket/auth.js
import { verifyAccessToken } from "../auth/jwt.js";
import { prisma } from "../prisma.js";

export function setupSocketAuth(io) {
  io.use(async (socket, next) => {
    try {
      const token =
        socket.handshake.auth?.token ||
        (socket.handshake.headers.authorization?.split(" ")[1] ?? "");
      const deviceId =
        socket.handshake.auth?.deviceId ||
        socket.handshake.headers["x-device-id"] ||
        "";

      if (!token || !deviceId) throw new Error("Missing credentials");

      const payload = verifyAccessToken(token);
      if (payload.did !== deviceId) throw new Error("Device mismatch");

      const userId = Number(payload.sub);
      const user = await prisma.user.findUnique({ where: { id: userId } });
      if (!user || user.tokenVersion !== payload.tv) throw new Error("Invalid user");

      socket.data.userId = userId;
      socket.data.deviceId = deviceId;

      return next();
    } catch {
      return next(new Error("Unauthorized"));
    }
  });

  io.on("connection", (socket) => {
    const userId = socket.data.userId;
    socket.join(`user:${userId}`);
    socket.emit("ready", { ok: true });
  });
}
