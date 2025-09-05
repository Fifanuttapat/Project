// auth/controller.js (หรือไฟล์ที่ทำ login)
import { randomUUID } from 'crypto';
import jwt from 'jsonwebtoken';
import { prisma } from '../prisma.js';

export async function login(req, res) {
  const { email, password } = req.body;
  const user = await prisma.user.findUnique({ where: { email } });
  if (!user) return res.status(401).json({ message: 'Invalid credentials' });

  // ตรวจรหัสผ่าน...
  
  const rtJti = randomUUID();

  // สร้าง Session
  const session = await prisma.session.create({
    data: {
      userId: user.id,
      rtJti, // เก็บใน DB
      deviceId: req.body.deviceId || randomUUID(),
      userAgent: req.headers['user-agent'],
      ip: req.ip,
      expiresAt: new Date(Date.now() + 1000 * 60 * 60 * 24 * 7) // 7 วัน
    }
  });

  // สร้าง Refresh Token พร้อม rtJti
  const refreshToken = jwt.sign(
    { userId: user.id, sessionId: session.id, rtJti },
    process.env.REFRESH_TOKEN_SECRET,
    { expiresIn: '7d' }
  );

  res.json({ refreshToken });
}
// auth/controller.js (หรือไฟล์ที่ทำ login)
import { randomUUID } from 'crypto';
import jwt from 'jsonwebtoken';
import { prisma } from '../prisma.js';

export async function login(req, res) {
  const { email, password } = req.body;
  const user = await prisma.user.findUnique({ where: { email } });
  if (!user) return res.status(401).json({ message: 'Invalid credentials' });

  // ตรวจรหัสผ่าน...
  
  const rtJti = randomUUID();

  // สร้าง Session
  const session = await prisma.session.create({
    data: {
      userId: user.id,
      rtJti, // เก็บใน DB
      deviceId: req.body.deviceId || randomUUID(),
      userAgent: req.headers['user-agent'],
      ip: req.ip,
      expiresAt: new Date(Date.now() + 1000 * 60 * 60 * 24 * 7) // 7 วัน
    }
  });

  // สร้าง Refresh Token พร้อม rtJti
  const refreshToken = jwt.sign(
    { userId: user.id, sessionId: session.id, rtJti },
    process.env.REFRESH_TOKEN_SECRET,
    { expiresIn: '7d' }
  );

  res.json({ refreshToken });
}
