// src/audit/index.js
export { default as auditRouter } from "./audit.routes.js";
export { requireAdmin } from "./audit.sec.js";
export { writeAuditLog } from "./producer.js";

export function auditContext() {
  return (_req, _res, next) => next();
}
