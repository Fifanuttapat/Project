// RBAC guard แบบเรียบง่าย
import { prisma } from '../prisma.js';

export function roleGuard(requiredRole) {
  return async (req, res, next) => {
    try {
      const userId = req.user?.id;
      if (!userId) return res.status(401).json({ message: 'Unauthenticated' });

      // คุณอาจฝัง role ใน access token ก็ได้ แต่ตัวอย่างนี้อ่านจาก DB
      const user = await prisma.user.findUnique({
        where: { id: userId },
        select: { role: true },
      });
      if (!user) return res.status(401).json({ message: 'Unauthenticated' });

      if (user.role !== requiredRole)
        return res.status(403).json({ message: 'Forbidden: require role ' + requiredRole });

      next();
    } catch (e) {
      next(e);
    }
  };
}
