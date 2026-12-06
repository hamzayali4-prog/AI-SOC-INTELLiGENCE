import crypto from 'node:crypto';
import net from 'node:net';
import type { NextFunction, Request, Response } from 'express';
import { db } from '../db/database.ts';

// Ephemeral in-memory fallback if SOC_SESSION_SECRET is not injected via environment
const EPHEMERAL_SECRET = crypto.randomBytes(32).toString('hex');
function getSigningKey(): string {
  return process.env.SOC_SESSION_SECRET && process.env.SOC_SESSION_SECRET.length >= 16
    ? process.env.SOC_SESSION_SECRET
    : EPHEMERAL_SECRET;
}

const ENCRYPTION_KEY = crypto.scryptSync(getSigningKey(), 'ai-soc-intelligence-vault-salt', 32);

export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

export function verifyPassword(password: string, storedHash: string): boolean {
  const parts = storedHash.split(':');
  if (parts.length !== 2) return false;
  const [salt, expectedHex] = parts;
  const derived = crypto.scryptSync(password, salt, 64);
  const expectedBuf = Buffer.from(expectedHex, 'hex');
  if (derived.length !== expectedBuf.length) return false;
  return crypto.timingSafeEqual(derived, expectedBuf);
}

export function encryptSecret(plaintext: string): string {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', ENCRYPTION_KEY, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${iv.toString('hex')}:${tag.toString('hex')}:${encrypted.toString('hex')}`;
}

export function decryptSecret(payload: string): string {
  const parts = payload.split(':');
  if (parts.length !== 3) return '';
  const iv = Buffer.from(parts[0], 'hex');
  const tag = Buffer.from(parts[1], 'hex');
  const encrypted = Buffer.from(parts[2], 'hex');
  const decipher = crypto.createDecipheriv('aes-256-gcm', ENCRYPTION_KEY, iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(encrypted), decipher.final()]).toString('utf8');
}

export interface SessionPayload {
  userId: string;
  email: string;
  fullName: string;
  roleId: string;
  roleName: string;
  orgId: string;
  permissions: string[];
  exp: number;
}

export function signSessionToken(payload: Omit<SessionPayload, 'exp'>): string {
  const fullPayload: SessionPayload = {
    ...payload,
    exp: Date.now() + 8 * 60 * 60 * 1000, // 8 hours
  };
  const encoded = Buffer.from(JSON.stringify(fullPayload), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', getSigningKey()).update(encoded).digest('base64url');
  return `${encoded}.${sig}`;
}

export function verifySessionToken(token: string): SessionPayload | null {
  const dotIdx = token.indexOf('.');
  if (dotIdx === -1) return null;
  const encoded = token.slice(0, dotIdx);
  const sig = token.slice(dotIdx + 1);
  const expectedSig = crypto.createHmac('sha256', getSigningKey()).update(encoded).digest('base64url');
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }
  try {
    const parsed = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8')) as SessionPayload;
    if (!parsed.exp || parsed.exp < Date.now()) return null;
    return parsed;
  } catch {
    return null;
  }
}

export interface AuthenticatedRequest extends Request {
  user?: SessionPayload;
  activeOrgId?: string;
}

export function requireAuth(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Authentication required' });
    return;
  }
  const token = header.slice('Bearer '.length).trim();
  const session = verifySessionToken(token);
  if (!session) {
    res.status(401).json({ error: 'Invalid or expired session token' });
    return;
  }
  // Re-verify user still active in database
  const userRow = db
    .prepare('SELECT id, status, org_id FROM users WHERE id = ?')
    .get(session.userId) as { id: string; status: string; org_id: string } | undefined;
  if (!userRow || userRow.status !== 'active') {
    res.status(401).json({ error: 'User account is inactive or no longer exists' });
    return;
  }

  req.user = session;
  // Organization-level data isolation: only Administrators with orgs:switch can inspect another org
  const requestedOrg = typeof req.headers['x-organization-id'] === 'string'
    ? req.headers['x-organization-id'].trim()
    : '';
  if (requestedOrg && requestedOrg !== session.orgId && session.permissions.includes('orgs:switch')) {
    const orgExists = db.prepare('SELECT id FROM organizations WHERE id = ?').get(requestedOrg);
    req.activeOrgId = orgExists ? requestedOrg : session.orgId;
  } else {
    req.activeOrgId = session.orgId;
  }
  next();
}

export function requirePermission(permission: string) {
  return (req: AuthenticatedRequest, res: Response, next: NextFunction): void => {
    if (!req.user) {
      res.status(401).json({ error: 'Authentication required' });
      return;
    }
    if (!req.user.permissions.includes(permission)) {
      logAudit({
        orgId: req.activeOrgId || req.user.orgId,
        userId: req.user.userId,
        userEmail: req.user.email,
        action: `rbac_denied:${permission}`,
        resourceType: 'api_endpoint',
        resourceId: req.originalUrl,
        outcome: 'denied',
        ipAddress: req.ip || 'unknown',
        details: { method: req.method, requiredPermission: permission, role: req.user.roleName },
      });
      res.status(403).json({
        error: `Forbidden: Role '${req.user.roleName}' lacks '${permission}' permission`,
      });
      return;
    }
    next();
  };
}

export function logAudit(entry: {
  orgId: string;
  userId?: string | null;
  userEmail: string;
  action: string;
  resourceType: string;
  resourceId?: string | null;
  outcome: 'success' | 'denied' | 'error';
  ipAddress?: string;
  details?: Record<string, unknown>;
}): void {
  try {
    db.prepare(
      `INSERT INTO audit_logs (id, org_id, user_id, user_email, action, resource_type, resource_id, outcome, ip_address, details_json, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(
      `aud_${crypto.randomUUID().slice(0, 12)}`,
      entry.orgId,
      entry.userId ?? null,
      entry.userEmail,
      entry.action,
      entry.resourceType,
      entry.resourceId ?? null,
      entry.outcome,
      entry.ipAddress ?? 'internal',
      JSON.stringify(entry.details ?? {}),
      new Date().toISOString()
    );
  } catch {
    // Audit logging must not crash request handler
  }
}

export function isPrivateOrLoopbackHost(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  if (lower === 'localhost' || lower.endsWith('.local') || lower === '::1') return true;
  if (net.isIPv4(lower)) {
    const parts = lower.split('.').map(Number);
    if (parts[0] === 127) return true;
    if (parts[0] === 10) return true;
    if (parts[0] === 169 && parts[1] === 254) return true;
    if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true;
    if (parts[0] === 192 && parts[1] === 168) return true;
    if (parts[0] === 0) return true;
  }
  if (net.isIPv6(lower)) {
    if (lower === '::1' || lower.startsWith('fe80:') || lower.startsWith('fc') || lower.startsWith('fd')) {
      return true;
    }
  }
  return false;
}

export function validateExternalServiceUrl(rawUrl: string): { valid: boolean; reason?: string; url?: URL } {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
      return { valid: false, reason: 'Only http:// and https:// schemes are permitted.' };
    }
    if (isPrivateOrLoopbackHost(parsed.hostname)) {
      return {
        valid: false,
        reason: 'Outbound requests to loopback, link-local metadata, or RFC1918 private addresses are blocked from the sandbox runtime.',
      };
    }
    return { valid: true, url: parsed };
  } catch {
    return { valid: false, reason: 'Invalid URL format.' };
  }
}

const rateBuckets = new Map<string, { count: number; resetAt: number }>();

export function createRateLimiter(maxRequests: number, windowMs: number) {
  return (req: Request, res: Response, next: NextFunction): void => {
    const key = `${req.ip || 'unknown'}:${req.baseUrl}`;
    const now = Date.now();
    const bucket = rateBuckets.get(key);
    if (!bucket || bucket.resetAt < now) {
      rateBuckets.set(key, { count: 1, resetAt: now + windowMs });
      next();
      return;
    }
    bucket.count += 1;
    if (bucket.count > maxRequests) {
      res.status(429).json({ error: 'Rate limit exceeded. Please wait before retrying.' });
      return;
    }
    next();
  };
}
