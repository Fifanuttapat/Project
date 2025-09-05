// src/socket/index.js
import { Server } from 'socket.io';
import { createAdapter } from '@socket.io/redis-adapter';
import { createClient } from 'redis';
import { verifyAccessToken } from '../auth/jwt.js';
import { prisma } from '../prisma.js';

function getEnv(name, def) {
  const v = process.env[name];
  return v === undefined || v === '' ? def : v;
}

export async function startSocket(httpServer) {
  const path = getEnv('SOCKET_IO_PATH', '/socket.io');
  const origin = (getEnv('SOCKET_IO_CORS_ORIGIN', '') || '').split(',').filter(Boolean) || true;
  const io = new Server(httpServer, { path, cors: { origin, credentials: true } });

  const redisUrl = getEnv('SOCKET_REDIS_URL', process.env.REDIS_URL || 'redis://localhost:6379');
  if (redisUrl) {
    const pub = createClient({ url: redisUrl });
    const sub = createClient({ url: redisUrl });
    await pub.connect(); await sub.connect();
    io.adapter(createAdapter(pub, sub));
  }

  io.use(async (socket, next) => {
    try {
      const token = socket.handshake.auth?.token || socket.handshake.query?.token;
      const deviceId = socket.handshake.headers['x-device-id'] || socket.handshake.auth?.deviceId || null;
      if (!token || !deviceId) return next(new Error('UNAUTHORIZED'));
      const payload = verifyAccessToken(token);
      const sid = Number(payload.sid);
      if (!sid) return next(new Error('UNAUTHORIZED'));

      const sess = await prisma.session.findUnique({ where: { id: sid }, select: { id: true, deviceId: true, userId: true, revokedAt: true }});
      if (!sess || sess.revokedAt) return next(new Error('UNAUTHORIZED'));
      if ((sess.deviceId ?? '') !== String(deviceId)) return next(new Error('DEVICE_MISMATCH'));

      socket.data.userId = sess.userId;
      socket.data.sessionId = sess.id;
      socket.data.deviceId = sess.deviceId;
      return next();
    } catch {
      return next(new Error('UNAUTHORIZED'));
    }
  });

  io.on('connection', (socket) => {
    socket.join(`u:${socket.data.userId}`);
    socket.on('disconnect', () => {});
  });

  return io;
}
