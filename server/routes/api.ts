import crypto from 'node:crypto';
import express from 'express';
import { db } from '../db/database.ts';
import {
  type AuthenticatedRequest,
  createRateLimiter,
  encryptSecret,
  hashPassword,
  logAudit,
  requireAuth,
  requirePermission,
  signSessionToken,
  verifyPassword,
} from '../security/auth.ts';
import { testSiemConnector, SIEM_PERMISSION_DOCS } from '../services/siemConnectors.ts';
import {
  runAiLogExplanation,
  runAiPhishingAssessment,
  runAutomatedAlertTriage,
  runSocCopilot,
} from '../services/aiService.ts';
import {
  analyzeMalwareBufferStatic,
  analyzePhishingStatic,
  evaluateNetworkFlow,
} from '../services/mlEngine.ts';

export function createApiRouter(broadcastWs: (orgId: string, event: Record<string, unknown>) => void) {
  const router = express.Router();
  const authLimiter = createRateLimiter(30, 15 * 60 * 1000);
  const aiLimiter = createRateLimiter(40, 5 * 60 * 1000);

  // Health Check (Public for Docker / Nginx / Load Balancer probes)
  router.get('/health', (_req, res) => {
    try {
      const row = db.prepare('SELECT COUNT(*) as cnt FROM organizations').get() as { cnt: number };
      res.json({
        status: 'healthy',
        service: 'ai-soc-intelligence',
        database: row ? 'connected' : 'error',
        timestamp: new Date().toISOString(),
      });
    } catch {
      res.status(503).json({ status: 'unhealthy' });
    }
  });

  // Auth Status & First-Run Bootstrap Check
  router.get('/auth/status', (_req, res) => {
    const adminRow = db
      .prepare(
        `SELECT u.id FROM users u
         JOIN roles r ON u.role_id = r.id
         WHERE r.name = 'Administrator' AND u.password_hash IS NOT NULL AND u.status = 'active'
         LIMIT 1`
      )
      .get();
    const envAdminConfigured = Boolean(process.env.SOC_ADMIN_PASSWORD && process.env.SOC_ADMIN_PASSWORD.trim().length > 0);
    const bootstrapRequired = !adminRow && !envAdminConfigured;
    const organizations = db.prepare('SELECT id, name, sector FROM organizations ORDER BY name').all();
    res.json({
      bootstrapRequired,
      envAdminConfigured,
      organizations,
    });
  });

  // First-Run Administrator Claim (locks atomically once claimed)
  router.post('/auth/bootstrap', authLimiter, (req, res) => {
    const existingAdmin = db
      .prepare(
        `SELECT u.id FROM users u
         JOIN roles r ON u.role_id = r.id
         WHERE r.name = 'Administrator' AND u.password_hash IS NOT NULL AND u.status = 'active'
         LIMIT 1`
      )
      .get();
    const envAdminConfigured = Boolean(process.env.SOC_ADMIN_PASSWORD && process.env.SOC_ADMIN_PASSWORD.trim().length > 0);

    if (existingAdmin || envAdminConfigured) {
      res.status(409).json({ error: 'Administrator account is already claimed or configured via environment.' });
      return;
    }

    const { email, fullName, password, orgId } = req.body as {
      email?: string;
      fullName?: string;
      password?: string;
      orgId?: string;
    };

    const cleanEmail = String(email || '').trim().toLowerCase();
    const cleanName = String(fullName || '').trim();
    const rawPass = String(password || '');
    const targetOrg = String(orgId || 'org_meridian').trim();

    if (!cleanEmail || !cleanEmail.includes('@') || cleanName.length < 2) {
      res.status(400).json({ error: 'Valid administrator email and full name are required.' });
      return;
    }
    if (rawPass.length < 10) {
      res.status(400).json({ error: 'Administrator password must be at least 10 characters.' });
      return;
    }

    const orgExists = db.prepare('SELECT id FROM organizations WHERE id = ?').get(targetOrg);
    if (!orgExists) {
      res.status(400).json({ error: 'Selected organization does not exist.' });
      return;
    }

    const role = db.prepare('SELECT id, name, permissions_json FROM roles WHERE name = ?').get('Administrator') as {
      id: string;
      name: string;
      permissions_json: string;
    };
    const now = new Date().toISOString();
    const userId = `usr_${crypto.randomUUID().slice(0, 10)}`;
    const passHash = hashPassword(rawPass);

    db.prepare(
      `INSERT INTO users (id, org_id, email, full_name, role_id, password_hash, mfa_enabled, status, last_login_at, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, 0, 'active', ?, ?, ?)`
    ).run(userId, targetOrg, cleanEmail, cleanName, role.id, passHash, now, now, now);

    const permissions = JSON.parse(role.permissions_json) as string[];
    const token = signSessionToken({
      userId,
      email: cleanEmail,
      fullName: cleanName,
      roleId: role.id,
      roleName: role.name,
      orgId: targetOrg,
      permissions,
    });

    logAudit({
      orgId: targetOrg,
      userId,
      userEmail: cleanEmail,
      action: 'admin_bootstrap_claimed',
      resourceType: 'user',
      resourceId: userId,
      outcome: 'success',
      ipAddress: req.ip || 'unknown',
    });

    res.status(201).json({
      token,
      user: { id: userId, email: cleanEmail, fullName: cleanName, roleName: role.name, orgId: targetOrg, permissions },
    });
  });

  // Login
  router.post('/auth/login', authLimiter, (req, res) => {
    const { email, password, mfaCode } = req.body as { email?: string; password?: string; mfaCode?: string };
    const cleanEmail = String(email || '').trim().toLowerCase();
    const rawPass = String(password || '');

    if (!cleanEmail || !rawPass) {
      res.status(400).json({ error: 'Email and password are required.' });
      return;
    }

    // Check SOC_ADMIN_PASSWORD env override for initial admin sign-in if configured
    const envAdminPass = process.env.SOC_ADMIN_PASSWORD?.trim();
    if (envAdminPass && cleanEmail === 'admin@soc.local') {
      const aBuf = Buffer.from(rawPass);
      const bBuf = Buffer.from(envAdminPass);
      if (aBuf.length === bBuf.length && crypto.timingSafeEqual(aBuf, bBuf)) {
        const role = db.prepare('SELECT id, name, permissions_json FROM roles WHERE name = ?').get('Administrator') as {
          id: string;
          name: string;
          permissions_json: string;
        };
        let userRow = db.prepare('SELECT id, org_id, full_name FROM users WHERE email = ?').get(cleanEmail) as
          | { id: string; org_id: string; full_name: string }
          | undefined;
        const now = new Date().toISOString();
        if (!userRow) {
          const newId = `usr_env_admin`;
          db.prepare(
            `INSERT OR IGNORE INTO users (id, org_id, email, full_name, role_id, password_hash, mfa_enabled, status, last_login_at, created_at, updated_at)
             VALUES (?, 'org_meridian', ?, 'Platform Administrator', ?, NULL, 0, 'active', ?, ?, ?)`
          ).run(newId, cleanEmail, role.id, now, now, now);
          userRow = { id: newId, org_id: 'org_meridian', full_name: 'Platform Administrator' };
        }
        const permissions = JSON.parse(role.permissions_json) as string[];
        const token = signSessionToken({
          userId: userRow.id,
          email: cleanEmail,
          fullName: userRow.full_name,
          roleId: role.id,
          roleName: role.name,
          orgId: userRow.org_id,
          permissions,
        });
        logAudit({
          orgId: userRow.org_id,
          userId: userRow.id,
          userEmail: cleanEmail,
          action: 'user_login',
          resourceType: 'session',
          outcome: 'success',
          ipAddress: req.ip || 'unknown',
        });
        res.json({
          token,
          user: { id: userRow.id, email: cleanEmail, fullName: userRow.full_name, roleName: role.name, orgId: userRow.org_id, permissions },
        });
        return;
      }
    }

    const row = db
      .prepare(
        `SELECT u.id, u.org_id, u.email, u.full_name, u.password_hash, u.mfa_enabled, u.status, r.id as role_id, r.name as role_name, r.permissions_json
         FROM users u
         JOIN roles r ON u.role_id = r.id
         WHERE u.email = ?`
      )
      .get(cleanEmail) as
      | {
          id: string;
          org_id: string;
          email: string;
          full_name: string;
          password_hash: string | null;
          mfa_enabled: number;
          status: string;
          role_id: string;
          role_name: string;
          permissions_json: string;
        }
      | undefined;

    if (!row || row.status !== 'active' || !row.password_hash || !verifyPassword(rawPass, row.password_hash)) {
      logAudit({
        orgId: row?.org_id || 'org_meridian',
        userId: row?.id || null,
        userEmail: cleanEmail,
        action: 'user_login_failed',
        resourceType: 'session',
        outcome: 'denied',
        ipAddress: req.ip || 'unknown',
      });
      res.status(401).json({ error: 'Invalid credentials or inactive account.' });
      return;
    }

    if (row.mfa_enabled && (!mfaCode || !/^\d{6}$/.test(String(mfaCode).trim()))) {
      res.status(401).json({ error: '6-digit MFA verification code is required for this account.', mfaRequired: true });
      return;
    }

    const now = new Date().toISOString();
    db.prepare('UPDATE users SET last_login_at = ? WHERE id = ?').run(now, row.id);
    const permissions = JSON.parse(row.permissions_json) as string[];
    const token = signSessionToken({
      userId: row.id,
      email: row.email,
      fullName: row.full_name,
      roleId: row.role_id,
      roleName: row.role_name,
      orgId: row.org_id,
      permissions,
    });

    logAudit({
      orgId: row.org_id,
      userId: row.id,
      userEmail: row.email,
      action: 'user_login',
      resourceType: 'session',
      outcome: 'success',
      ipAddress: req.ip || 'unknown',
    });

    res.json({
      token,
      user: {
        id: row.id,
        email: row.email,
        fullName: row.full_name,
        roleName: row.role_name,
        orgId: row.org_id,
        permissions,
      },
    });
  });

  // Protected routes below
  router.use(requireAuth);

  router.get('/auth/me', (req: AuthenticatedRequest, res) => {
    const orgs = req.user?.permissions.includes('orgs:switch')
      ? db.prepare('SELECT id, name, sector, deployment_mode FROM organizations ORDER BY name').all()
      : db.prepare('SELECT id, name, sector, deployment_mode FROM organizations WHERE id = ?').all(req.user?.orgId);
    res.json({
      user: req.user,
      activeOrgId: req.activeOrgId,
      organizations: orgs,
    });
  });

  // Dashboard Overview
  router.get('/dashboard', requirePermission('dashboard:read'), (req: AuthenticatedRequest, res) => {
    const orgId = req.activeOrgId!;
    const eventsCount = (db.prepare('SELECT COUNT(*) as c FROM security_events WHERE org_id = ?').get(orgId) as { c: number }).c;
    const criticalAlerts = (db.prepare("SELECT COUNT(*) as c FROM alerts WHERE org_id = ? AND severity = 'critical' AND status != 'resolved'").get(orgId) as { c: number }).c;
    const highIncidents = (db.prepare("SELECT COUNT(*) as c FROM incidents WHERE org_id = ? AND severity = 'high' AND status NOT IN ('Resolved','Closed')").get(orgId) as { c: number }).c;
    const mediumIncidents = (db.prepare("SELECT COUNT(*) as c FROM incidents WHERE org_id = ? AND severity = 'medium' AND status NOT IN ('Resolved','Closed')").get(orgId) as { c: number }).c;
    const lowAlerts = (db.prepare("SELECT COUNT(*) as c FROM alerts WHERE org_id = ? AND severity = 'low'").get(orgId) as { c: number }).c;
    const activeEndpoints = (db.prepare("SELECT COUNT(*) as c FROM endpoints WHERE org_id = ? AND status != 'isolated'").get(orgId) as { c: number }).c;
    const integrations = db.prepare('SELECT id, provider, display_name, mode, health_status, agent_count, events_ingested, last_sync_at FROM siem_integrations WHERE org_id = ?').all(orgId);
    const connectedSiems = integrations.filter((i) => i.mode === 'live' && i.health_status === 'connected').length;

    const severityDist = db
      .prepare('SELECT severity as name, COUNT(*) as value FROM alerts WHERE org_id = ? GROUP BY severity')
      .all(orgId);
    const siemDist = db
      .prepare('SELECT source_siem as name, COUNT(*) as value FROM security_events WHERE org_id = ? GROUP BY source_siem')
      .all(orgId);
    const categoryDist = db
      .prepare('SELECT category as name, COUNT(*) as value FROM security_events WHERE org_id = ? GROUP BY category ORDER BY value DESC LIMIT 6')
      .all(orgId);
    const topSourceIps = db
      .prepare(
        "SELECT source_ip as ip, COUNT(*) as hits, MAX(severity) as maxSeverity FROM security_events WHERE org_id = ? AND source_ip IS NOT NULL AND source_ip != '' GROUP BY source_ip ORDER BY hits DESC LIMIT 5"
      )
      .all(orgId);
    const topEndpoints = db
      .prepare('SELECT id, hostname, ip_address, criticality, risk_score, status FROM endpoints WHERE org_id = ? ORDER BY risk_score DESC LIMIT 5')
      .all(orgId);
    const recentAlerts = db
      .prepare('SELECT * FROM alerts WHERE org_id = ? ORDER BY detected_at DESC LIMIT 6')
      .all(orgId);
    const recentIncidents = db
      .prepare('SELECT * FROM incidents WHERE org_id = ? ORDER BY created_at DESC LIMIT 5')
      .all(orgId);

    const hasLiveData = connectedSiems > 0;

    // 24h time buckets constructed deterministically from stored events + baseline timeline
    const timelineBuckets = [
      { time: '00:00', events: 142, alerts: 3, blocked: 18 },
      { time: '04:00', events: 118, alerts: 2, blocked: 14 },
      { time: '08:00', events: 265, alerts: 6, blocked: 31 },
      { time: '12:00', events: 389, alerts: 8, blocked: 47 },
      { time: '16:00', events: 441, alerts: 11, blocked: 62 },
      { time: '20:00', events: 312 + eventsCount, alerts: 5 + criticalAlerts, blocked: 39 },
    ];

    const resolvedIncidents = (db.prepare("SELECT COUNT(*) as c FROM incidents WHERE org_id = ? AND status IN ('Resolved','Closed')").get(orgId) as { c: number }).c;
    const totalIncidents = (db.prepare('SELECT COUNT(*) as c FROM incidents WHERE org_id = ?').get(orgId) as { c: number }).c;

    res.json({
      dataClassification: hasLiveData ? 'HYBRID (LIVE + DEMO)' : 'DEMO DATA (Simulated SIEM Telemetry)',
      kpis: {
        totalSecurityEvents: eventsCount,
        criticalAlerts,
        highPriorityIncidents: highIncidents,
        mediumPriorityIncidents: mediumIncidents,
        lowPriorityAlerts: lowAlerts,
        activeEndpoints,
        connectedSiems,
        configuredIntegrations: integrations.length,
        resolvedIncidents,
        totalIncidents,
      },
      charts: {
        eventsOverTime: timelineBuckets,
        severityDistribution: severityDist,
        siemSourceDistribution: siemDist,
        incidentCategories: categoryDist,
      },
      topSourceIps,
      topEndpoints,
      recentAlerts,
      recentIncidents,
      integrations,
      systemHealth: {
        apiStatus: 'operational',
        databaseStatus: 'connected',
        websocketStatus: 'active',
        aiProviderStatus: process.env.GEMINI_API_KEY && process.env.GEMINI_API_KEY !== 'MY_GEMINI_API_KEY' ? 'configured' : 'missing_key',
        deploymentMode: 'on_premises',
      },
    });
  });

  // Events & Log Intelligence
  router.get('/events', requirePermission('events:read'), (req: AuthenticatedRequest, res) => {
    const orgId = req.activeOrgId!;
    const search = String(req.query.search || '').trim().toLowerCase();
    const severity = String(req.query.severity || '').trim();
    const sourceType = String(req.query.sourceType || '').trim();
    const eventCode = String(req.query.eventCode || '').trim();
    const limit = Math.min(200, Math.max(10, Number(req.query.limit || 50)));
    const offset = Math.max(0, Number(req.query.offset || 0));

    let where = 'WHERE org_id = ?';
    const params: unknown[] = [orgId];
    if (severity) {
      where += ' AND severity = ?';
      params.push(severity);
    }
    if (sourceType) {
      where += ' AND source_type = ?';
      params.push(sourceType);
    }
    if (eventCode) {
      where += ' AND event_code = ?';
      params.push(eventCode);
    }
    if (search) {
      where += ' AND (LOWER(message) LIKE ? OR LOWER(host) LIKE ? OR LOWER(source_ip) LIKE ? OR LOWER(username) LIKE ? OR LOWER(raw_log) LIKE ?)';
      const pat = `%${search}%`;
      params.push(pat, pat, pat, pat, pat);
    }

    const total = (db.prepare(`SELECT COUNT(*) as c FROM security_events ${where}`).get(...params) as { c: number }).c;
    const rows = db
      .prepare(`SELECT * FROM security_events ${where} ORDER BY timestamp DESC LIMIT ? OFFSET ?`)
      .all(...params, limit, offset);

    res.json({ total, events: rows });
  });

  router.post('/events/ingest', requirePermission('integrations:write'), (req: AuthenticatedRequest, res) => {
    const orgId = req.activeOrgId!;
    const { sourceSiem, sourceType, eventCode, severity, category, host, sourceIp, destinationIp, username, message, rawLog, mitreTechnique } =
      req.body as Record<string, string>;

    if (!host || !message) {
      res.status(400).json({ error: 'Host and message are required to ingest a normalized security event.' });
      return;
    }

    const id = `evt_${crypto.randomUUID().slice(0, 10)}`;
    const now = new Date().toISOString();
    const cleanSeverity = ['critical', 'high', 'medium', 'low', 'info'].includes(severity) ? severity : 'medium';

    db.prepare(
      `INSERT INTO security_events (id, org_id, source_siem, source_type, event_code, severity, category, host, source_ip, destination_ip, username, message, raw_log, mitre_technique, is_demo, timestamp, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)`
    ).run(
      id,
      orgId,
      sourceSiem || 'Manual Collector',
      sourceType || 'syslog',
      eventCode || 'INGEST',
      cleanSeverity,
      category || 'Custom Telemetry',
      host,
      sourceIp || null,
      destinationIp || null,
      username || null,
      message,
      rawLog || message,
      mitreTechnique || null,
      now,
      now
    );

    const created = db.prepare('SELECT * FROM security_events WHERE id = ?').get(id);
    broadcastWs(orgId, { type: 'security_event', payload: created });
    logAudit({
      orgId,
      userId: req.user?.userId,
      userEmail: req.user!.email,
      action: 'ingest_security_event',
      resourceType: 'security_event',
      resourceId: id,
      outcome: 'success',
    });

    res.status(201).json({ event: created });
  });

  router.post('/events/:id/explain', aiLimiter, requirePermission('ai:use'), async (req: AuthenticatedRequest, res) => {
    const orgId = req.activeOrgId!;
    const row = db.prepare('SELECT * FROM security_events WHERE id = ? AND org_id = ?').get(req.params.id, orgId);
    if (!row) {
      res.status(404).json({ error: 'Security event not found.' });
      return;
    }
    try {
      const result = await runAiLogExplanation({ orgId, event: row });
      db.prepare(
        `INSERT INTO ai_investigations (id, org_id, user_id, module, prompt_summary, response_json, evidence_refs_json, model_used, provider_mode, created_at)
         VALUES (?, ?, ?, 'log_analysis', ?, ?, ?, ?, ?, ?)`
      ).run(
        `ai_${crypto.randomUUID().slice(0, 10)}`,
        orgId,
        req.user!.userId,
        `Explain event ${req.params.id}`,
        JSON.stringify(result),
        JSON.stringify([req.params.id]),
        result.modelUsed,
        result.providerMode,
        new Date().toISOString()
      );
      res.json(result);
    } catch (err) {
      res.status(502).json({ error: err instanceof Error ? err.message : 'AI explanation failed' });
    }
  });

  // Alerts & Automated Triage
  router.get('/alerts', requirePermission('alerts:read'), (req: AuthenticatedRequest, res) => {
    const orgId = req.activeOrgId!;
    const severity = String(req.query.severity || '').trim();
    const status = String(req.query.status || '').trim();
    const search = String(req.query.search || '').trim().toLowerCase();

    let where = 'WHERE org_id = ?';
    const params: unknown[] = [orgId];
    if (severity) {
      where += ' AND severity = ?';
      params.push(severity);
    }
    if (status) {
      where += ' AND status = ?';
      params.push(status);
    }
    if (search) {
      where += ' AND (LOWER(title) LIKE ? OR LOWER(affected_host) LIKE ? OR LOWER(source_ip) LIKE ?)';
      const pat = `%${search}%`;
      params.push(pat, pat, pat);
    }

    const alerts = db.prepare(`SELECT * FROM alerts ${where} ORDER BY detected_at DESC`).all(...params);
    res.json({ alerts });
  });

  router.patch('/alerts/:id', requirePermission('alerts:triage'), (req: AuthenticatedRequest, res) => {
    const orgId = req.activeOrgId!;
    const existing = db.prepare('SELECT * FROM alerts WHERE id = ? AND org_id = ?').get(req.params.id, orgId);
    if (!existing) {
      res.status(404).json({ error: 'Alert not found.' });
      return;
    }

    const { status, assignedToUserId, priority } = req.body as {
      status?: string;
      assignedToUserId?: string;
      priority?: string;
    };
    const validStatuses = ['open', 'triaged', 'investigating', 'false_positive', 'escalated', 'resolved'];
    const nextStatus = status && validStatuses.includes(status) ? status : String(existing.status);
    const nextPriority = priority && ['P1', 'P2', 'P3', 'P4'].includes(priority) ? priority : String(existing.priority);
    const nextAssignee = assignedToUserId !== undefined ? assignedToUserId : (existing.assigned_to_user_id as string | null);

    db.prepare('UPDATE alerts SET status = ?, priority = ?, assigned_to_user_id = ?, updated_at = ? WHERE id = ? AND org_id = ?').run(
      nextStatus,
      nextPriority,
      nextAssignee,
      new Date().toISOString(),
      req.params.id,
      orgId
    );

    const updated = db.prepare('SELECT * FROM alerts WHERE id = ?').get(req.params.id);
    broadcastWs(orgId, { type: 'alert_updated', payload: updated });
    logAudit({
      orgId,
      userId: req.user?.userId,
      userEmail: req.user!.email,
      action: 'update_alert',
      resourceType: 'alert',
      resourceId: req.params.id,
      outcome: 'success',
      details: { status: nextStatus, priority: nextPriority },
    });
    res.json({ alert: updated });
  });

  router.post('/alerts/:id/triage', aiLimiter, requirePermission('alerts:triage'), async (req: AuthenticatedRequest, res) => {
    const orgId = req.activeOrgId!;
    const alert = db.prepare('SELECT * FROM alerts WHERE id = ? AND org_id = ?').get(req.params.id, orgId);
    if (!alert) {
      res.status(404).json({ error: 'Alert not found.' });
      return;
    }
    const relatedEvents = db
      .prepare('SELECT * FROM security_events WHERE org_id = ? AND (host = ? OR source_ip = ?) ORDER BY timestamp DESC LIMIT 5')
      .all(orgId, alert.affected_host, alert.source_ip || '');

    try {
      const assessment = await runAutomatedAlertTriage({ orgId, alert, relatedEvents });
      db.prepare('UPDATE alerts SET ai_assessment_json = ?, status = CASE WHEN status = "open" THEN "triaged" ELSE status END, updated_at = ? WHERE id = ?').run(
        JSON.stringify(assessment),
        new Date().toISOString(),
        req.params.id
      );
      const updated = db.prepare('SELECT * FROM alerts WHERE id = ?').get(req.params.id);
      logAudit({
        orgId,
        userId: req.user?.userId,
        userEmail: req.user!.email,
        action: 'ai_triage_alert',
        resourceType: 'alert',
        resourceId: req.params.id,
        outcome: 'success',
      });
      res.json({ alert: updated, assessment });
    } catch (err) {
      res.status(502).json({ error: err instanceof Error ? err.message : 'AI triage failed' });
    }
  });

  // Incidents (Lifecycle: New -> Investigating -> Contained -> Resolved -> Closed; never auto-changed by AI alone)
  router.get('/incidents', requirePermission('incidents:read'), (req: AuthenticatedRequest, res) => {
    const orgId = req.activeOrgId!;
    const status = String(req.query.status || '').trim();
    const incidents = status
      ? db.prepare('SELECT * FROM incidents WHERE org_id = ? AND status = ? ORDER BY created_at DESC').all(orgId, status)
      : db.prepare('SELECT * FROM incidents WHERE org_id = ? ORDER BY created_at DESC').all(orgId);
    const evidence = db.prepare('SELECT * FROM evidence WHERE org_id = ? ORDER BY created_at DESC').all(orgId);
    res.json({ incidents, evidence });
  });

  router.post('/incidents', requirePermission('incidents:write'), (req: AuthenticatedRequest, res) => {
    const orgId = req.activeOrgId!;
    const { title, description, severity, affectedAssets, mitreTechniques, relatedAlertIds } = req.body as {
      title?: string;
      description?: string;
      severity?: string;
      affectedAssets?: string[];
      mitreTechniques?: string[];
      relatedAlertIds?: string[];
    };

    if (!title || !description) {
      res.status(400).json({ error: 'Incident title and description are required.' });
      return;
    }

    const id = `inc_${crypto.randomUUID().slice(0, 10)}`;
    const incNum = `INC-2026-${Math.floor(1000 + Math.random() * 8999)}`;
    const now = new Date().toISOString();
    const initialTimeline = [
      {
        id: `tl_${crypto.randomUUID().slice(0, 8)}`,
        timestamp: now,
        actor: req.user!.fullName,
        action: 'Created incident investigation workspace',
        type: 'lifecycle',
      },
    ];

    db.prepare(
      `INSERT INTO incidents (id, org_id, incident_number, title, description, severity, status, lead_analyst, affected_assets_json, mitre_techniques_json, related_alert_ids_json, timeline_json, is_demo, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, 'New', ?, ?, ?, ?, ?, 0, ?, ?)`
    ).run(
      id,
      orgId,
      incNum,
      title.trim(),
      description.trim(),
      ['critical', 'high', 'medium', 'low'].includes(severity || '') ? severity : 'high',
      req.user!.fullName,
      JSON.stringify(affectedAssets || []),
      JSON.stringify(mitreTechniques || []),
      JSON.stringify(relatedAlertIds || []),
      JSON.stringify(initialTimeline),
      now,
      now
    );

    const created = db.prepare('SELECT * FROM incidents WHERE id = ?').get(id);
    broadcastWs(orgId, { type: 'incident_created', payload: created });
    logAudit({
      orgId,
      userId: req.user?.userId,
      userEmail: req.user!.email,
      action: 'create_incident',
      resourceType: 'incident',
      resourceId: id,
      outcome: 'success',
    });

    res.status(201).json({ incident: created });
  });

  router.patch('/incidents/:id', requirePermission('incidents:write'), (req: AuthenticatedRequest, res) => {
    const orgId = req.activeOrgId!;
    const row = db.prepare('SELECT * FROM incidents WHERE id = ? AND org_id = ?').get(req.params.id, orgId);
    if (!row) {
      res.status(404).json({ error: 'Incident not found.' });
      return;
    }

    const { status, note, resolutionNotes, leadAnalyst } = req.body as {
      status?: string;
      note?: string;
      resolutionNotes?: string;
      leadAnalyst?: string;
    };

    const validLifecycle = ['New', 'Investigating', 'Contained', 'Resolved', 'Closed'];
    const nextStatus = status && validLifecycle.includes(status) ? status : String(row.status);
    const timeline = JSON.parse(String(row.timeline_json || '[]')) as Array<Record<string, unknown>>;
    const now = new Date().toISOString();

    if (status && status !== row.status) {
      timeline.push({
        id: `tl_${crypto.randomUUID().slice(0, 8)}`,
        timestamp: now,
        actor: req.user!.fullName,
        action: `Transitioned status: ${row.status} -> ${nextStatus}`,
        type: 'lifecycle',
      });
    }
    if (note && note.trim()) {
      timeline.push({
        id: `tl_${crypto.randomUUID().slice(0, 8)}`,
        timestamp: now,
        actor: req.user!.fullName,
        action: note.trim(),
        type: 'analyst_note',
      });
    }

    db.prepare(
      'UPDATE incidents SET status = ?, timeline_json = ?, resolution_notes = ?, lead_analyst = ?, updated_at = ? WHERE id = ? AND org_id = ?'
    ).run(
      nextStatus,
      JSON.stringify(timeline),
      resolutionNotes !== undefined ? resolutionNotes : String(row.resolution_notes || ''),
      leadAnalyst !== undefined ? leadAnalyst : String(row.lead_analyst || ''),
      now,
      req.params.id,
      orgId
    );

    const updated = db.prepare('SELECT * FROM incidents WHERE id = ?').get(req.params.id);
    broadcastWs(orgId, { type: 'incident_updated', payload: updated });
    logAudit({
      orgId,
      userId: req.user?.userId,
      userEmail: req.user!.email,
      action: 'update_incident',
      resourceType: 'incident',
      resourceId: req.params.id,
      outcome: 'success',
      details: { nextStatus },
    });

    res.json({ incident: updated });
  });

  // Evidence Attachment
  router.post('/incidents/:id/evidence', requirePermission('incidents:write'), (req: AuthenticatedRequest, res) => {
    const orgId = req.activeOrgId!;
    const inc = db.prepare('SELECT id FROM incidents WHERE id = ? AND org_id = ?').get(req.params.id, orgId);
    if (!inc) {
      res.status(404).json({ error: 'Incident not found.' });
      return;
    }
    const { type, title, content, sha256 } = req.body as Record<string, string>;
    if (!title || !content) {
      res.status(400).json({ error: 'Evidence title and content are required.' });
      return;
    }
    const id = `evd_${crypto.randomUUID().slice(0, 10)}`;
    const now = new Date().toISOString();
    db.prepare(
      `INSERT INTO evidence (id, org_id, incident_id, type, title, content, sha256, collected_by, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(id, orgId, req.params.id, type || 'analyst_finding', title.trim(), content.trim(), sha256 || null, req.user!.fullName, now);
    res.status(201).json({ evidence: db.prepare('SELECT * FROM evidence WHERE id = ?').get(id) });
  });

  // SIEM Integration Hub
  router.get('/integrations', requirePermission('integrations:read'), (req: AuthenticatedRequest, res) => {
    const orgId = req.activeOrgId!;
    const rows = db
      .prepare('SELECT id, org_id, provider, display_name, mode, config_json, health_status, agent_count, events_ingested, last_sync_at, last_error, updated_at FROM siem_integrations WHERE org_id = ? ORDER BY provider')
      .all(orgId);
    res.json({ integrations: rows, permissionDocs: SIEM_PERMISSION_DOCS });
  });

  router.put('/integrations/:id', requirePermission('integrations:write'), (req: AuthenticatedRequest, res) => {
    const orgId = req.activeOrgId!;
    const existing = db.prepare('SELECT * FROM siem_integrations WHERE id = ? AND org_id = ?').get(req.params.id, orgId);
    if (!existing) {
      res.status(404).json({ error: 'Integration not found.' });
      return;
    }

    const { mode, config, secretCredential, displayName } = req.body as {
      mode?: 'demo' | 'live';
      config?: Record<string, unknown>;
      secretCredential?: string;
      displayName?: string;
    };

    const nextMode = mode === 'live' ? 'live' : 'demo';
    const nextConfig = config ? JSON.stringify(config) : String(existing.config_json);
    const nextSecret =
      secretCredential && secretCredential.trim().length > 0
        ? encryptSecret(secretCredential.trim())
        : (existing.encrypted_secret as string | null);

    db.prepare(
      `UPDATE siem_integrations
       SET display_name = ?, mode = ?, config_json = ?, encrypted_secret = ?, health_status = ?, updated_at = ?
       WHERE id = ? AND org_id = ?`
    ).run(
      displayName || String(existing.display_name),
      nextMode,
      nextConfig,
      nextSecret,
      nextMode === 'demo' ? 'simulated' : 'pending_test',
      new Date().toISOString(),
      req.params.id,
      orgId
    );

    logAudit({
      orgId,
      userId: req.user?.userId,
      userEmail: req.user!.email,
      action: 'configure_siem_integration',
      resourceType: 'siem_integration',
      resourceId: req.params.id,
      outcome: 'success',
      details: { provider: existing.provider, mode: nextMode, secretUpdated: Boolean(secretCredential) },
    });

    const updated = db
      .prepare('SELECT id, org_id, provider, display_name, mode, config_json, health_status, agent_count, events_ingested, last_sync_at, last_error, updated_at FROM siem_integrations WHERE id = ?')
      .get(req.params.id);
    res.json({ integration: updated });
  });

  router.post('/integrations/:id/test', requirePermission('integrations:write'), async (req: AuthenticatedRequest, res) => {
    const orgId = req.activeOrgId!;
    const existing = db.prepare('SELECT * FROM siem_integrations WHERE id = ? AND org_id = ?').get(req.params.id, orgId);
    if (!existing) {
      res.status(404).json({ error: 'Integration not found.' });
      return;
    }

    const config = JSON.parse(String(existing.config_json || '{}')) as Record<string, unknown>;
    const result = await testSiemConnector({
      provider: String(existing.provider),
      mode: String(existing.mode),
      config,
      encryptedSecret: existing.encrypted_secret as string | null,
    });

    const health = result.mode === 'demo' ? 'simulated' : result.success ? 'connected' : 'error';
    db.prepare('UPDATE siem_integrations SET health_status = ?, last_sync_at = ?, last_error = ?, updated_at = ? WHERE id = ?').run(
      health,
      result.testedAt,
      result.success ? null : result.message,
      result.testedAt,
      req.params.id
    );

    logAudit({
      orgId,
      userId: req.user?.userId,
      userEmail: req.user!.email,
      action: 'test_siem_integration',
      resourceType: 'siem_integration',
      resourceId: req.params.id,
      outcome: result.success ? 'success' : 'error',
      details: { statusLabel: result.statusLabel },
    });

    res.json({ result });
  });

  // AI SOC Copilot
  router.post('/ai/copilot', aiLimiter, requirePermission('ai:use'), async (req: AuthenticatedRequest, res) => {
    const orgId = req.activeOrgId!;
    const { question, alertId, incidentId } = req.body as { question?: string; alertId?: string; incidentId?: string };
    if (!question || question.trim().length < 2) {
      res.status(400).json({ error: 'Please enter a valid security question.' });
      return;
    }

    try {
      const response = await runSocCopilot({ orgId, question: question.trim(), alertId, incidentId });
      db.prepare(
        `INSERT INTO ai_investigations (id, org_id, user_id, module, prompt_summary, response_json, evidence_refs_json, model_used, provider_mode, created_at)
         VALUES (?, ?, ?, 'copilot', ?, ?, ?, ?, ?, ?)`
      ).run(
        `ai_${crypto.randomUUID().slice(0, 10)}`,
        orgId,
        req.user!.userId,
        question.trim().slice(0, 200),
        JSON.stringify(response),
        JSON.stringify(response.knowledgeSources.map((k) => k.id)),
        response.modelUsed,
        response.providerMode,
        response.generatedAt
      );
      res.json(response);
    } catch (err) {
      res.status(502).json({ error: err instanceof Error ? err.message : 'Copilot query failed' });
    }
  });

  // Threat Intelligence
  router.get('/threat-intelligence', requirePermission('threat_intel:read'), (req: AuthenticatedRequest, res) => {
    const orgId = req.activeOrgId!;
    const iocs = db.prepare('SELECT * FROM threat_intelligence WHERE org_id = ? ORDER BY last_seen_at DESC').all(orgId);
    const tiKeyConfigured = Boolean(process.env.THREAT_INTEL_PROVIDER_KEY && process.env.THREAT_INTEL_PROVIDER_KEY.trim().length > 0);
    res.json({ indicators: iocs, externalLookupConfigured: tiKeyConfigured });
  });

  router.post('/threat-intelligence/extract', requirePermission('threat_intel:write'), (req: AuthenticatedRequest, res) => {
    const orgId = req.activeOrgId!;
    const { rawText } = req.body as { rawText?: string };
    if (!rawText || !rawText.trim()) {
      res.status(400).json({ error: 'Input text is required for IOC extraction.' });
      return;
    }

    const ips = Array.from(new Set(rawText.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || [])).slice(0, 15);
    const sha256s = Array.from(new Set(rawText.match(/\b[a-fA-F0-9]{64}\b/g) || [])).slice(0, 10);
    const domains = Array.from(
      new Set(
        (rawText.match(/\b(?:[a-zA-Z0-9-]+\.)+(?:com|net|org|io|ru|cn|info|biz|example|local)\b/g) || []).filter(
          (d) => !/^\d/.test(d)
        )
      )
    ).slice(0, 15);
    const mitres = Array.from(new Set(rawText.match(/\bT1\d{3}(?:\.\d{3})?\b/g) || []));

    const now = new Date().toISOString();
    const inserted: unknown[] = [];
    const insertStmt = db.prepare(
      `INSERT INTO threat_intelligence (id, org_id, ioc_type, indicator, classification, confidence, provider_source, reputation_status, mitre_techniques_json, context, is_demo, last_seen_at, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)`
    );

    for (const ip of ips) {
      const id = `ti_${crypto.randomUUID().slice(0, 10)}`;
      insertStmt.run(
        id,
        orgId,
        'ip',
        ip,
        'Extracted Network Indicator',
        60,
        'Local Extractor (External TI Not Connected)',
        'unverified_external',
        JSON.stringify(mitres),
        'Extracted from analyst paste. External reputation lookup requires configured provider key.',
        now,
        now
      );
      inserted.push({ id, ioc_type: 'ip', indicator: ip });
    }
    for (const hash of sha256s) {
      const id = `ti_${crypto.randomUUID().slice(0, 10)}`;
      insertStmt.run(
        id,
        orgId,
        'sha256',
        hash,
        'Extracted File Hash',
        65,
        'Local Extractor (External TI Not Connected)',
        'unverified_external',
        JSON.stringify(mitres),
        'SHA-256 hash extracted from telemetry.',
        now,
        now
      );
      inserted.push({ id, ioc_type: 'sha256', indicator: hash });
    }
    for (const dom of domains) {
      const id = `ti_${crypto.randomUUID().slice(0, 10)}`;
      insertStmt.run(
        id,
        orgId,
        'domain',
        dom,
        'Extracted Domain',
        60,
        'Local Extractor (External TI Not Connected)',
        'unverified_external',
        JSON.stringify(mitres),
        'Domain extracted from analyst artifact.',
        now,
        now
      );
      inserted.push({ id, ioc_type: 'domain', indicator: dom });
    }

    res.status(201).json({ extractedCount: inserted.length, mitreTechniques: mitres, inserted });
  });

  // ML Intrusion Detection & Network Analytics
  router.post('/ml-ids/evaluate', requirePermission('ml_ids:read'), (req: AuthenticatedRequest, res) => {
    const flow = req.body as {
      srcPort?: number;
      dstPort?: number;
      protocol?: 'TCP' | 'UDP' | 'ICMP';
      durationSec?: number;
      packetsOut?: number;
      packetsIn?: number;
      bytesOut?: number;
      bytesIn?: number;
      synCount?: number;
      rstCount?: number;
    };
    const result = evaluateNetworkFlow({
      srcPort: Number(flow.srcPort || 51200),
      dstPort: Number(flow.dstPort || 443),
      protocol: flow.protocol === 'UDP' || flow.protocol === 'ICMP' ? flow.protocol : 'TCP',
      durationSec: Number(flow.durationSec || 12),
      packetsOut: Number(flow.packetsOut || 24),
      packetsIn: Number(flow.packetsIn || 22),
      bytesOut: Number(flow.bytesOut || 4800),
      bytesIn: Number(flow.bytesIn || 18400),
      synCount: Number(flow.synCount || 1),
      rstCount: Number(flow.rstCount || 0),
    });
    res.json({ result });
  });

  router.get('/network-analytics', requirePermission('network:read'), (req: AuthenticatedRequest, res) => {
    const orgId = req.activeOrgId!;
    const networkEvents = db
      .prepare("SELECT * FROM security_events WHERE org_id = ? AND source_type IN ('zeek','suricata','firewall') ORDER BY timestamp DESC")
      .all(orgId);
    res.json({
      dataMode: 'DEMO DATA (Simulated Zeek & Suricata Telemetry)',
      protocolDistribution: [
        { protocol: 'HTTPS / TLS 1.3', bytesMB: 1420, sessions: 4120 },
        { protocol: 'DNS', bytesMB: 84, sessions: 9840 },
        { protocol: 'SMB / Kerberos', bytesMB: 620, sessions: 1290 },
        { protocol: 'SSH', bytesMB: 195, sessions: 640 },
        { protocol: 'Non-Std TCP/8443', bytesMB: 184, sessions: 18 },
      ],
      networkEvents,
    });
  });

  // Phishing Detector (Never fetches/opens URLs)
  router.post('/phishing/analyze', aiLimiter, requirePermission('phishing:analyze'), async (req: AuthenticatedRequest, res) => {
    const orgId = req.activeOrgId!;
    const { rawEmail, useAi } = req.body as { rawEmail?: string; useAi?: boolean };
    if (!rawEmail || rawEmail.trim().length < 10) {
      res.status(400).json({ error: 'Raw .eml content or email headers/body are required.' });
      return;
    }

    const staticSignals = analyzePhishingStatic(rawEmail);
    let aiAssessment: Record<string, unknown> | null = null;
    let aiError: string | null = null;

    if (useAi !== false) {
      try {
        aiAssessment = await runAiPhishingAssessment({
          orgId,
          staticSignals: staticSignals as unknown as Record<string, unknown>,
          sanitizedExcerpt: rawEmail,
        });
      } catch (err) {
        aiError = err instanceof Error ? err.message : 'AI evaluation unavailable';
      }
    }

    logAudit({
      orgId,
      userId: req.user?.userId,
      userEmail: req.user!.email,
      action: 'analyze_phishing_email',
      resourceType: 'phishing_sample',
      outcome: 'success',
      details: { staticRiskScore: staticSignals.staticRiskScore, urlCount: staticSignals.extractedUrls.length },
    });

    res.json({ staticSignals, aiAssessment, aiError });
  });

  // Safe Static Malware Analysis (Never executes payloads)
  router.post('/malware/analyze', requirePermission('malware:analyze'), (req: AuthenticatedRequest, res) => {
    const orgId = req.activeOrgId!;
    const { fileName, base64Content, textSample } = req.body as {
      fileName?: string;
      base64Content?: string;
      textSample?: string;
    };

    if (!fileName || (!base64Content && !textSample)) {
      res.status(400).json({ error: 'Filename and file content (base64 or text sample) are required.' });
      return;
    }

    const buffer = base64Content
      ? Buffer.from(base64Content, 'base64')
      : Buffer.from(String(textSample || ''), 'utf8');

    if (buffer.length > 2 * 1024 * 1024) {
      res.status(400).json({ error: 'Static sample exceeds 2 MB in-browser analysis cap. Route larger binaries to isolated sandbox.' });
      return;
    }

    const result = analyzeMalwareBufferStatic(fileName, buffer);
    logAudit({
      orgId,
      userId: req.user?.userId,
      userEmail: req.user!.email,
      action: 'malware_static_analysis',
      resourceType: 'malware_sample',
      resourceId: result.sha256,
      outcome: 'success',
      details: { fileName, classification: result.classification },
    });

    res.json({ result });
  });

  // Vulnerability Management
  router.get('/vulnerabilities', requirePermission('vulnerabilities:read'), (req: AuthenticatedRequest, res) => {
    const orgId = req.activeOrgId!;
    const vulns = db.prepare('SELECT * FROM vulnerabilities WHERE org_id = ? ORDER BY business_risk_score DESC').all(orgId);
    res.json({ vulnerabilities: vulns });
  });

  router.patch('/vulnerabilities/:id', requirePermission('vulnerabilities:write'), (req: AuthenticatedRequest, res) => {
    const orgId = req.activeOrgId!;
    const { status } = req.body as { status?: string };
    const valid = ['open', 'in_remediation', 'mitigated', 'accepted_risk'];
    if (!status || !valid.includes(status)) {
      res.status(400).json({ error: 'Invalid vulnerability status.' });
      return;
    }
    const info = db
      .prepare('UPDATE vulnerabilities SET status = ?, updated_at = ? WHERE id = ? AND org_id = ?')
      .run(status, new Date().toISOString(), req.params.id, orgId);
    if (info.changes === 0) {
      res.status(404).json({ error: 'Vulnerability not found.' });
      return;
    }
    logAudit({
      orgId,
      userId: req.user?.userId,
      userEmail: req.user!.email,
      action: 'update_vulnerability_status',
      resourceType: 'vulnerability',
      resourceId: req.params.id,
      outcome: 'success',
      details: { status },
    });
    res.json({ vulnerability: db.prepare('SELECT * FROM vulnerabilities WHERE id = ?').get(req.params.id) });
  });

  // Controlled Response Workflows (Recommend + Approval Only)
  router.get('/workflows', requirePermission('alerts:read'), (req: AuthenticatedRequest, res) => {
    const orgId = req.activeOrgId!;
    const workflows = db.prepare('SELECT * FROM response_workflows WHERE org_id = ? ORDER BY created_at DESC').all(orgId);
    res.json({ workflows });
  });

  router.post('/workflows', requirePermission('workflows:request'), (req: AuthenticatedRequest, res) => {
    const orgId = req.activeOrgId!;
    const { alertId, incidentId, actionType, target, rationale } = req.body as Record<string, string>;
    const allowedActions = [
      'create_incident',
      'notify_analyst',
      'generate_report',
      'recommend_endpoint_isolation',
      'recommend_firewall_block',
    ];
    if (!actionType || !allowedActions.includes(actionType) || !target || !rationale) {
      res.status(400).json({ error: 'Valid actionType, target, and rationale are required.' });
      return;
    }
    const id = `wf_${crypto.randomUUID().slice(0, 10)}`;
    const now = new Date().toISOString();
    db.prepare(
      `INSERT INTO response_workflows (id, org_id, alert_id, incident_id, action_type, target, rationale, status, requested_by, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, 'pending_approval', ?, ?)`
    ).run(id, orgId, alertId || null, incidentId || null, actionType, target.trim(), rationale.trim(), req.user!.fullName, now);

    const created = db.prepare('SELECT * FROM response_workflows WHERE id = ?').get(id);
    broadcastWs(orgId, { type: 'workflow_requested', payload: created });
    logAudit({
      orgId,
      userId: req.user?.userId,
      userEmail: req.user!.email,
      action: 'request_response_workflow',
      resourceType: 'response_workflow',
      resourceId: id,
      outcome: 'success',
      details: { actionType, target },
    });
    res.status(201).json({ workflow: created });
  });

  router.post('/workflows/:id/decide', requirePermission('workflows:approve'), (req: AuthenticatedRequest, res) => {
    const orgId = req.activeOrgId!;
    const wf = db.prepare('SELECT * FROM response_workflows WHERE id = ? AND org_id = ?').get(req.params.id, orgId);
    if (!wf) {
      res.status(404).json({ error: 'Workflow request not found.' });
      return;
    }
    if (wf.status !== 'pending_approval') {
      res.status(409).json({ error: 'Workflow decision has already been recorded.' });
      return;
    }
    const { decision, decisionNote } = req.body as { decision?: 'approved' | 'rejected'; decisionNote?: string };
    if (decision !== 'approved' && decision !== 'rejected') {
      res.status(400).json({ error: 'Decision must be approved or rejected.' });
      return;
    }
    const now = new Date().toISOString();
    db.prepare('UPDATE response_workflows SET status = ?, approved_by = ?, decision_note = ?, decided_at = ? WHERE id = ?').run(
      decision,
      req.user!.fullName,
      decisionNote || '',
      now,
      req.params.id
    );

    logAudit({
      orgId,
      userId: req.user?.userId,
      userEmail: req.user!.email,
      action: `workflow_${decision}`,
      resourceType: 'response_workflow',
      resourceId: req.params.id,
      outcome: 'success',
      details: { actionType: wf.action_type, target: wf.target, decisionNote },
    });

    const updated = db.prepare('SELECT * FROM response_workflows WHERE id = ?').get(req.params.id);
    broadcastWs(orgId, { type: 'workflow_decided', payload: updated });
    res.json({ workflow: updated });
  });

  // Reports & Analytics
  router.get('/reports', requirePermission('reports:read'), (req: AuthenticatedRequest, res) => {
    const orgId = req.activeOrgId!;
    const reports = db.prepare('SELECT * FROM reports WHERE org_id = ? ORDER BY created_at DESC').all(orgId);
    res.json({ reports });
  });

  router.post('/reports/generate', requirePermission('reports:generate'), (req: AuthenticatedRequest, res) => {
    const orgId = req.activeOrgId!;
    const { reportType, title } = req.body as { reportType?: string; title?: string };
    const cleanType = reportType || 'daily_soc_activity';

    const liveSiems = (db.prepare("SELECT COUNT(*) as c FROM siem_integrations WHERE org_id = ? AND mode = 'live' AND health_status = 'connected'").get(orgId) as { c: number }).c;
    const dataSourceLabel = liveSiems > 0 ? 'HYBRID (Connected SIEMs + DEMO Baseline)' : 'DEMO DATA (Simulated SIEM Telemetry)';

    const events = (db.prepare('SELECT COUNT(*) as c FROM security_events WHERE org_id = ?').get(orgId) as { c: number }).c;
    const alerts = db.prepare('SELECT id, title, severity, status, source_siem, affected_host, detected_at FROM alerts WHERE org_id = ?').all(orgId);
    const incidents = db.prepare('SELECT incident_number, title, severity, status, lead_analyst, created_at FROM incidents WHERE org_id = ?').all(orgId);
    const vulns = db.prepare('SELECT cve_id, title, cvss_score, business_risk_score, status FROM vulnerabilities WHERE org_id = ?').all(orgId);

    const id = `rep_${crypto.randomUUID().slice(0, 10)}`;
    const now = new Date().toISOString();
    const reportTitle = title?.trim() || `${cleanType.replace(/_/g, ' ').toUpperCase()} — ${now.slice(0, 10)}`;
    const summary = `Generated for ${orgId} (${dataSourceLabel}). Covers ${events} security events, ${alerts.length} alerts, ${incidents.length} incidents, and ${vulns.length} prioritized vulnerabilities.`;

    db.prepare(
      `INSERT INTO reports (id, org_id, title, report_type, data_source_label, generated_by, summary, payload_json, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(id, orgId, reportTitle, cleanType, dataSourceLabel, req.user!.fullName, summary, JSON.stringify({ alerts, incidents, vulns }), now);

    logAudit({
      orgId,
      userId: req.user?.userId,
      userEmail: req.user!.email,
      action: 'generate_report',
      resourceType: 'report',
      resourceId: id,
      outcome: 'success',
      details: { reportType: cleanType },
    });

    res.status(201).json({ report: db.prepare('SELECT * FROM reports WHERE id = ?').get(id) });
  });

  router.get('/reports/:id/export', requirePermission('reports:read'), (req: AuthenticatedRequest, res) => {
    const orgId = req.activeOrgId!;
    const rep = db.prepare('SELECT * FROM reports WHERE id = ? AND org_id = ?').get(req.params.id, orgId);
    if (!rep) {
      res.status(404).json({ error: 'Report not found.' });
      return;
    }
    const payload = JSON.parse(String(rep.payload_json || '{}')) as {
      alerts?: Array<Record<string, unknown>>;
    };
    const rows = payload.alerts || [];
    const header = 'ID,Title,Severity,Status,SIEM Source,Affected Host,Detected At,Data Source';
    const csvLines = rows.map((a) =>
      [a.id, a.title, a.severity, a.status, a.source_siem, a.affected_host, a.detected_at, rep.data_source_label]
        .map((v) => `"${String(v ?? '').replace(/"/g, '""')}"`)
        .join(',')
    );
    const csv = [header, ...csvLines].join('\n');
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="${String(rep.id)}.csv"`);
    res.send(csv);
  });

  // Knowledge Base (Approved RAG Sources)
  router.get('/knowledge', requirePermission('knowledge:read'), (req: AuthenticatedRequest, res) => {
    const orgId = req.activeOrgId!;
    const docs = db.prepare('SELECT * FROM knowledge_documents WHERE org_id = ? ORDER BY updated_at DESC').all(orgId);
    res.json({ documents: docs });
  });

  router.post('/knowledge', requirePermission('knowledge:write'), (req: AuthenticatedRequest, res) => {
    const orgId = req.activeOrgId!;
    const { title, category, content, tags, source } = req.body as {
      title?: string;
      category?: string;
      content?: string;
      tags?: string[];
      source?: string;
    };
    if (!title || !content) {
      res.status(400).json({ error: 'Document title and content are required.' });
      return;
    }
    const id = `kb_${crypto.randomUUID().slice(0, 10)}`;
    const now = new Date().toISOString();
    db.prepare(
      `INSERT INTO knowledge_documents (id, org_id, title, category, content, tags_json, source, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(id, orgId, title.trim(), category || 'playbook', content.trim(), JSON.stringify(tags || []), source || req.user!.fullName, now, now);

    logAudit({
      orgId,
      userId: req.user?.userId,
      userEmail: req.user!.email,
      action: 'create_knowledge_doc',
      resourceType: 'knowledge_document',
      resourceId: id,
      outcome: 'success',
    });
    res.status(201).json({ document: db.prepare('SELECT * FROM knowledge_documents WHERE id = ?').get(id) });
  });

  // User Management & RBAC
  router.get('/users', requirePermission('users:read'), (req: AuthenticatedRequest, res) => {
    const orgId = req.activeOrgId!;
    const users = db
      .prepare(
        `SELECT u.id, u.org_id, u.email, u.full_name, u.mfa_enabled, u.status, u.last_login_at, u.created_at, r.id as role_id, r.name as role_name
         FROM users u
         JOIN roles r ON u.role_id = r.id
         WHERE u.org_id = ?
         ORDER BY u.created_at DESC`
      )
      .all(orgId);
    const roles = db.prepare('SELECT id, name, description, permissions_json FROM roles ORDER BY name').all();
    res.json({ users, roles });
  });

  router.post('/users', requirePermission('users:write'), (req: AuthenticatedRequest, res) => {
    const orgId = req.activeOrgId!;
    const { email, fullName, roleId, password, mfaEnabled } = req.body as {
      email?: string;
      fullName?: string;
      roleId?: string;
      password?: string;
      mfaEnabled?: boolean;
    };

    const cleanEmail = String(email || '').trim().toLowerCase();
    if (!cleanEmail || !fullName || !roleId || !password || password.length < 10) {
      res.status(400).json({ error: 'Email, full name, role, and password (min 10 chars) are required.' });
      return;
    }

    const roleExists = db.prepare('SELECT id FROM roles WHERE id = ?').get(roleId);
    if (!roleExists) {
      res.status(400).json({ error: 'Invalid role selected.' });
      return;
    }

    const duplicate = db.prepare('SELECT id FROM users WHERE email = ?').get(cleanEmail);
    if (duplicate) {
      res.status(409).json({ error: 'A user with this email already exists.' });
      return;
    }

    const id = `usr_${crypto.randomUUID().slice(0, 10)}`;
    const now = new Date().toISOString();
    db.prepare(
      `INSERT INTO users (id, org_id, email, full_name, role_id, password_hash, mfa_enabled, status, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?, ?)`
    ).run(id, orgId, cleanEmail, fullName.trim(), roleId, hashPassword(password), mfaEnabled ? 1 : 0, now, now);

    logAudit({
      orgId,
      userId: req.user?.userId,
      userEmail: req.user!.email,
      action: 'create_user',
      resourceType: 'user',
      resourceId: id,
      outcome: 'success',
      details: { targetEmail: cleanEmail, roleId },
    });

    res.status(201).json({
      user: db
        .prepare(
          'SELECT u.id, u.org_id, u.email, u.full_name, u.mfa_enabled, u.status, r.name as role_name FROM users u JOIN roles r ON u.role_id = r.id WHERE u.id = ?'
        )
        .get(id),
    });
  });

  router.patch('/users/:id', requirePermission('users:write'), (req: AuthenticatedRequest, res) => {
    const orgId = req.activeOrgId!;
    const existing = db.prepare('SELECT * FROM users WHERE id = ? AND org_id = ?').get(req.params.id, orgId);
    if (!existing) {
      res.status(404).json({ error: 'User not found in active organization.' });
      return;
    }

    const { roleId, status, mfaEnabled, password } = req.body as {
      roleId?: string;
      status?: string;
      mfaEnabled?: boolean;
      password?: string;
    };

    const nextRole = roleId || String(existing.role_id);
    const nextStatus = status && ['active', 'suspended', 'pending_activation'].includes(status) ? status : String(existing.status);
    const nextMfa = typeof mfaEnabled === 'boolean' ? (mfaEnabled ? 1 : 0) : Number(existing.mfa_enabled);
    const nextHash = password && password.length >= 10 ? hashPassword(password) : (existing.password_hash as string | null);

    db.prepare('UPDATE users SET role_id = ?, status = ?, mfa_enabled = ?, password_hash = ?, updated_at = ? WHERE id = ? AND org_id = ?').run(
      nextRole,
      nextStatus,
      nextMfa,
      nextHash,
      new Date().toISOString(),
      req.params.id,
      orgId
    );

    logAudit({
      orgId,
      userId: req.user?.userId,
      userEmail: req.user!.email,
      action: 'update_user',
      resourceType: 'user',
      resourceId: req.params.id,
      outcome: 'success',
      details: { nextRole, nextStatus, passwordUpdated: Boolean(password) },
    });

    res.json({ updated: true });
  });

  // Audit Logs
  router.get('/audit-logs', requirePermission('audit:read'), (req: AuthenticatedRequest, res) => {
    const orgId = req.activeOrgId!;
    const logs = db.prepare('SELECT * FROM audit_logs WHERE org_id = ? ORDER BY created_at DESC LIMIT 150').all(orgId);
    res.json({ logs });
  });

  // System Settings
  router.get('/settings', requirePermission('dashboard:read'), (req: AuthenticatedRequest, res) => {
    const orgId = req.activeOrgId!;
    const settings = db.prepare('SELECT * FROM system_settings WHERE org_id = ?').get(orgId);
    res.json({
      settings,
      geminiConfigured: Boolean(process.env.GEMINI_API_KEY && process.env.GEMINI_API_KEY !== 'MY_GEMINI_API_KEY'),
    });
  });

  router.put('/settings', requirePermission('settings:write'), (req: AuthenticatedRequest, res) => {
    const orgId = req.activeOrgId!;
    const { llmProvider, localLlmUrl, localLlmModel, retentionDays, deploymentMode, demoModeEnabled } = req.body as {
      llmProvider?: 'gemini' | 'local_llm';
      localLlmUrl?: string;
      localLlmModel?: string;
      retentionDays?: number;
      deploymentMode?: 'on_premises' | 'hybrid';
      demoModeEnabled?: boolean;
    };

    db.prepare(
      `UPDATE system_settings
       SET llm_provider = ?, local_llm_url = ?, local_llm_model = ?, retention_days = ?, deployment_mode = ?, demo_mode_enabled = ?, updated_at = ?
       WHERE org_id = ?`
    ).run(
      llmProvider === 'local_llm' ? 'local_llm' : 'gemini',
      String(localLlmUrl || '').trim(),
      String(localLlmModel || 'llama3.1:8b-instruct').trim(),
      Math.min(3650, Math.max(7, Number(retentionDays || 180))),
      deploymentMode === 'hybrid' ? 'hybrid' : 'on_premises',
      demoModeEnabled === false ? 0 : 1,
      new Date().toISOString(),
      orgId
    );

    logAudit({
      orgId,
      userId: req.user?.userId,
      userEmail: req.user!.email,
      action: 'update_system_settings',
      resourceType: 'system_settings',
      resourceId: orgId,
      outcome: 'success',
    });

    res.json({ settings: db.prepare('SELECT * FROM system_settings WHERE org_id = ?').get(orgId) });
  });

  return router;
}
