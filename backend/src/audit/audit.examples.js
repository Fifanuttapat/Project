import { AuditAction, AuditSeverity, AuditStatus } from "@prisma/client";

export async function loginSuccessExample(req, res) {
  await req.audit({
    action: AuditAction.AUTH_LOGIN,
    status: AuditStatus.SUCCESS,
    severity: AuditSeverity.MEDIUM,
    resource: { type: "user", id: String(req.user?.id), targetUserId: req.user?.id ?? null },
    meta: { method: "password" },
  });
  res.json({ ok: true });
}

export async function loginFailExample(req, res) {
  await req.audit({
    action: AuditAction.AUTH_LOGIN_FAIL,
    status: AuditStatus.FAILURE,
    severity: AuditSeverity.LOW,
    resource: { type: "user", id: String(req.body?.email || "") },
    meta: { reason: "INVALID_CREDENTIALS" },
  });
  res.status(401).json({ message: "invalid credentials" });
}

export async function changePasswordExample(req, res) {
  await req.audit({
    action: AuditAction.USER_CHANGE_PASSWORD,
    severity: AuditSeverity.HIGH,
    resource: { type: "user", id: String(req.user?.id), targetUserId: req.user?.id ?? null },
    meta: { via: "self-service" },
  });
  res.json({ ok: true });
}
