// src/audit/prisma.audit.js
import { PrismaClient } from '@prisma/client';

const url = process.env.AUDIT_DATABASE_URL || process.env.DATABASE_URL;

const prismaOptions = {
  datasources: { db: { url } },
  log: process.env.PRISMA_LOG_QUERIES === '1' ? ['query', 'info', 'warn', 'error'] : ['warn', 'error'],
};

const globalForAudit = globalThis;
export const auditPrisma = globalForAudit.__auditPrisma ?? new PrismaClient(prismaOptions);
if (process.env.NODE_ENV !== 'production') globalForAudit.__auditPrisma = auditPrisma;
