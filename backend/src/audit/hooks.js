// src/audit/hooks.js
import { writeAuditLog } from './audit.service.js';
import { AuditAction, AuditStatus, AuditSeverity, ActorType } from '@prisma/client';

export function actorFromReq(req) {
  const sid = req.auth?.sid ?? req.user?.sid ?? null;
  const userId = req.user?.id ?? null;
  const deviceId = req.get?.('x-device-id') ?? req.headers?.['x-device-id'] ?? null;
  const ip = req.ip ?? req.headers?.['x-forwarded-for'] ?? null;
  const userAgent = req.get?.('user-agent') ?? req.headers?.['user-agent'] ?? null;
  return { type: ActorType.USER, userId, sessionId: sid ? String(sid) : null, deviceId, ip, userAgent };
}

export function systemActor(req) {
  const ip = req?.ip ?? null;
  const userAgent = req?.headers?.['user-agent'] ?? null;
  return { type: ActorType.SYSTEM, userId: null, sessionId: null, deviceId: null, ip, userAgent };
}

export async function logLoginSuccess(req, user, session) {
  await writeAuditLog({
    action: AuditAction.AUTH_LOGIN,
    status: AuditStatus.SUCCESS,
    severity: AuditSeverity.LOW,
    actor: actorFromReq({ ...req, user: { id: user.id, sid: session?.id } }),
    resource: { type: 'user', id: String(user.id), targetUserId: user.id },
    meta: { email: user.email, sessionId: session?.id, deviceId: session?.deviceId }
  });
}

export async function logLoginFail(req, email, reason) {
  await writeAuditLog({
    action: AuditAction.AUTH_LOGIN_FAIL,
    status: AuditStatus.FAILURE,
    severity: AuditSeverity.MEDIUM,
    actor: actorFromReq(req),
    resource: { type: 'user-email', id: email ?? null, targetUserId: null },
    message: reason ?? null,
    meta: { email, reason }
  });
}

export async function logRefreshSuccess(req, session) {
  await writeAuditLog({
    action: AuditAction.AUTH_REFRESH,
    status: AuditStatus.SUCCESS,
    severity: AuditSeverity.LOW,
    actor: actorFromReq({ ...req, user: { id: session?.userId, sid: session?.id } }),
    resource: { type: 'session', id: String(session?.id ?? ''), targetUserId: session?.userId ?? null },
    meta: { sessionId: session?.id, rotatedAt: session?.rotatedAt ?? null }
  });
}

export async function logRefreshReuse(req, sessionId, details) {
  await writeAuditLog({
    action: AuditAction.AUTH_REFRESH,
    status: AuditStatus.FAILURE,
    severity: AuditSeverity.HIGH,
    actor: actorFromReq(req),
    resource: { type: 'session', id: String(sessionId ?? ''), targetUserId: null },
    message: 'Refresh token reuse detected',
    meta: { reason: 'reuse', ...details }
  });
}

export async function logRefreshDeviceMismatch(req, sessionId, expectedDeviceId) {
  await writeAuditLog({
    action: AuditAction.AUTH_REFRESH,
    status: AuditStatus.DENY,
    severity: AuditSeverity.MEDIUM,
    actor: actorFromReq(req),
    resource: { type: 'session', id: String(sessionId ?? ''), targetUserId: null },
    message: 'Device mismatch',
    meta: { expectedDeviceId }
  });
}

export async function logLogout(req, sessionId) {
  await writeAuditLog({
    action: AuditAction.AUTH_LOGOUT,
    status: AuditStatus.SUCCESS,
    severity: AuditSeverity.LOW,
    actor: actorFromReq(req),
    resource: { type: 'session', id: String(sessionId ?? ''), targetUserId: req.user?.id ?? null }
  });
}

export async function logMfaInitiate(req) {
  await writeAuditLog({
    action: AuditAction.AUTH_MFA_ENROLL,
    status: AuditStatus.SUCCESS,
    severity: AuditSeverity.MEDIUM,
    actor: actorFromReq(req),
    resource: { type: 'user', id: String(req.user?.id ?? ''), targetUserId: req.user?.id ?? null }
  });
}
export async function logMfaVerify(req) {
  await writeAuditLog({
    action: AuditAction.AUTH_MFA_VERIFY,
    status: AuditStatus.SUCCESS,
    severity: AuditSeverity.MEDIUM,
    actor: actorFromReq(req),
    resource: { type: 'user', id: String(req.user?.id ?? ''), targetUserId: req.user?.id ?? null }
  });
}
export async function logMfaDisable(req) {
  await writeAuditLog({
    action: AuditAction.AUTH_MFA_VERIFY,
    status: AuditStatus.SUCCESS,
    severity: AuditSeverity.MEDIUM,
    actor: actorFromReq(req),
    resource: { type: 'user', id: String(req.user?.id ?? ''), targetUserId: req.user?.id ?? null },
    message: 'MFA disabled'
  });
}

export async function logChangePassword(req) {
  await writeAuditLog({
    action: AuditAction.USER_CHANGE_PASSWORD,
    status: AuditStatus.SUCCESS,
    severity: AuditSeverity.MEDIUM,
    actor: actorFromReq(req),
    resource: { type: 'user', id: String(req.user?.id ?? ''), targetUserId: req.user?.id ?? null }
  });
}

export async function logChangeEmail(req, prevEmail, nextEmail) {
  await writeAuditLog({
    action: AuditAction.USER_CHANGE_EMAIL,
    status: AuditStatus.SUCCESS,
    severity: AuditSeverity.MEDIUM,
    actor: actorFromReq(req),
    resource: { type: 'user', id: String(req.user?.id ?? ''), targetUserId: req.user?.id ?? null },
    meta: { prevEmail, nextEmail }
  });
}

export async function logSettingsUpdate(req, patch) {
  await writeAuditLog({
    action: AuditAction.USER_SETTINGS_UPDATE,
    status: AuditStatus.SUCCESS,
    severity: AuditSeverity.LOW,
    actor: actorFromReq(req),
    resource: { type: 'user-settings', id: String(req.user?.id ?? ''), targetUserId: req.user?.id ?? null },
    meta: { patch }
  });
}

export async function logMediaUploadStart(req, key, info = {}) {
  await writeAuditLog({
    action: AuditAction.MEDIA_UPLOAD_START,
    status: AuditStatus.SUCCESS,
    severity: AuditSeverity.LOW,
    actor: actorFromReq(req),
    resource: { type: 'media', id: key ?? null, targetUserId: req.user?.id ?? null },
    meta: info
  });
}
export async function logMediaUploadComplete(req, key, info = {}) {
  await writeAuditLog({
    action: AuditAction.MEDIA_UPLOAD_COMPLETE,
    status: AuditStatus.SUCCESS,
    severity: AuditSeverity.LOW,
    actor: actorFromReq(req),
    resource: { type: 'media', id: key ?? null, targetUserId: req.user?.id ?? null },
    meta: info
  });
}
export async function logMediaVirusBlocked(req, key, details = {}) {
  await writeAuditLog({
    action: AuditAction.MEDIA_UPLOAD_VIRUS_BLOCK,
    status: AuditStatus.DENY,
    severity: AuditSeverity.HIGH,
    actor: actorFromReq(req),
    resource: { type: 'media', id: key ?? null, targetUserId: req.user?.id ?? null },
    meta: details,
    message: 'Malware detected'
  });
}

export async function logExportRequest(req, requestId) {
  await writeAuditLog({
    action: AuditAction.DATA_EXPORT_REQUEST,
    status: AuditStatus.SUCCESS,
    severity: AuditSeverity.LOW,
    actor: actorFromReq(req),
    resource: { type: 'data-export', id: String(requestId), targetUserId: req.user?.id ?? null }
  });
}
export async function logExportReady(req, requestId) {
  await writeAuditLog({
    action: AuditAction.DATA_EXPORT_READY,
    status: AuditStatus.SUCCESS,
    severity: AuditSeverity.LOW,
    actor: systemActor(req),
    resource: { type: 'data-export', id: String(requestId), targetUserId: req.user?.id ?? null }
  });
}
export async function logExportDownload(req, requestId) {
  await writeAuditLog({
    action: AuditAction.DATA_EXPORT_DOWNLOAD,
    status: AuditStatus.SUCCESS,
    severity: AuditSeverity.LOW,
    actor: actorFromReq(req),
    resource: { type: 'data-export', id: String(requestId), targetUserId: req.user?.id ?? null }
  });
}

export async function logAccountDeleteSchedule(req, mode, reason) {
  await writeAuditLog({
    action: AuditAction.ACCOUNT_DELETE_SCHEDULE,
    status: AuditStatus.SUCCESS,
    severity: AuditSeverity.MEDIUM,
    actor: actorFromReq(req),
    resource: { type: 'user', id: String(req.user?.id ?? ''), targetUserId: req.user?.id ?? null },
    meta: { mode, reason }
  });
}
export async function logAccountDeleteCancel(req) {
  await writeAuditLog({
    action: AuditAction.ACCOUNT_DELETE_CANCEL,
    status: AuditStatus.SUCCESS,
    severity: AuditSeverity.LOW,
    actor: actorFromReq(req),
    resource: { type: 'user', id: String(req.user?.id ?? ''), targetUserId: req.user?.id ?? null }
  });
}
export async function logAccountDeleteExecute(req, userId) {
  await writeAuditLog({
    action: AuditAction.ACCOUNT_DELETE_EXECUTE,
    status: AuditStatus.SUCCESS,
    severity: AuditSeverity.HIGH,
    actor: systemActor(req),
    resource: { type: 'user', id: String(userId), targetUserId: userId }
  });
}

export async function logAdminAction(req, message, meta) {
  await writeAuditLog({
    action: AuditAction.ADMIN_ACTION,
    status: AuditStatus.SUCCESS,
    severity: AuditSeverity.MEDIUM,
    actor: actorFromReq(req),
    resource: { type: 'admin', id: 'admin-action', targetUserId: null },
    message: message ?? null,
    meta: meta ?? null
  });
}
