import { DatabaseSync } from 'node:sqlite';
import fs from 'node:fs';
import path from 'node:path';

const DATA_DIR = path.resolve(process.cwd(), 'data');
if (!fs.existsSync(DATA_DIR)) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
}

const DB_PATH = path.join(DATA_DIR, 'soc_intelligence.db');
export const db = new DatabaseSync(DB_PATH);

export function initializeDatabase(): void {
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA foreign_keys = ON;

    CREATE TABLE IF NOT EXISTS organizations (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      sector TEXT NOT NULL,
      deployment_mode TEXT NOT NULL DEFAULT 'on_premises',
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS roles (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL UNIQUE,
      permissions_json TEXT NOT NULL,
      description TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      org_id TEXT NOT NULL,
      email TEXT NOT NULL UNIQUE,
      full_name TEXT NOT NULL,
      role_id TEXT NOT NULL,
      password_hash TEXT,
      mfa_enabled INTEGER NOT NULL DEFAULT 0,
      mfa_secret TEXT,
      status TEXT NOT NULL DEFAULT 'active',
      last_login_at TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      FOREIGN KEY (org_id) REFERENCES organizations(id),
      FOREIGN KEY (role_id) REFERENCES roles(id)
    );

    CREATE TABLE IF NOT EXISTS siem_integrations (
      id TEXT PRIMARY KEY,
      org_id TEXT NOT NULL,
      provider TEXT NOT NULL,
      display_name TEXT NOT NULL,
      mode TEXT NOT NULL DEFAULT 'demo',
      config_json TEXT NOT NULL,
      encrypted_secret TEXT,
      health_status TEXT NOT NULL DEFAULT 'simulated',
      agent_count INTEGER NOT NULL DEFAULT 0,
      events_ingested INTEGER NOT NULL DEFAULT 0,
      last_sync_at TEXT,
      last_error TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      FOREIGN KEY (org_id) REFERENCES organizations(id)
    );

    CREATE TABLE IF NOT EXISTS endpoints (
      id TEXT PRIMARY KEY,
      org_id TEXT NOT NULL,
      hostname TEXT NOT NULL,
      ip_address TEXT NOT NULL,
      os TEXT NOT NULL,
      agent_version TEXT NOT NULL,
      criticality TEXT NOT NULL,
      exposure TEXT NOT NULL,
      risk_score INTEGER NOT NULL DEFAULT 0,
      status TEXT NOT NULL DEFAULT 'online',
      last_seen_at TEXT NOT NULL,
      source_mode TEXT NOT NULL DEFAULT 'DEMO',
      FOREIGN KEY (org_id) REFERENCES organizations(id)
    );

    CREATE TABLE IF NOT EXISTS security_events (
      id TEXT PRIMARY KEY,
      org_id TEXT NOT NULL,
      source_siem TEXT NOT NULL,
      source_type TEXT NOT NULL,
      event_code TEXT,
      severity TEXT NOT NULL,
      category TEXT NOT NULL,
      host TEXT NOT NULL,
      source_ip TEXT,
      destination_ip TEXT,
      username TEXT,
      message TEXT NOT NULL,
      raw_log TEXT NOT NULL,
      mitre_technique TEXT,
      is_demo INTEGER NOT NULL DEFAULT 1,
      timestamp TEXT NOT NULL,
      created_at TEXT NOT NULL,
      FOREIGN KEY (org_id) REFERENCES organizations(id)
    );

    CREATE TABLE IF NOT EXISTS alerts (
      id TEXT PRIMARY KEY,
      org_id TEXT NOT NULL,
      title TEXT NOT NULL,
      description TEXT NOT NULL,
      source_siem TEXT NOT NULL,
      rule_id TEXT NOT NULL,
      severity TEXT NOT NULL,
      priority TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'open',
      affected_host TEXT NOT NULL,
      source_ip TEXT,
      destination_ip TEXT,
      mitre_technique TEXT,
      assigned_to_user_id TEXT,
      duplicate_count INTEGER NOT NULL DEFAULT 1,
      correlated_alert_ids_json TEXT NOT NULL DEFAULT '[]',
      ai_assessment_json TEXT,
      is_demo INTEGER NOT NULL DEFAULT 1,
      detected_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      FOREIGN KEY (org_id) REFERENCES organizations(id)
    );

    CREATE TABLE IF NOT EXISTS incidents (
      id TEXT PRIMARY KEY,
      org_id TEXT NOT NULL,
      incident_number TEXT NOT NULL UNIQUE,
      title TEXT NOT NULL,
      description TEXT NOT NULL,
      severity TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'New',
      assigned_to_user_id TEXT,
      lead_analyst TEXT,
      affected_assets_json TEXT NOT NULL DEFAULT '[]',
      mitre_techniques_json TEXT NOT NULL DEFAULT '[]',
      related_alert_ids_json TEXT NOT NULL DEFAULT '[]',
      timeline_json TEXT NOT NULL DEFAULT '[]',
      resolution_notes TEXT DEFAULT '',
      is_demo INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      FOREIGN KEY (org_id) REFERENCES organizations(id)
    );

    CREATE TABLE IF NOT EXISTS evidence (
      id TEXT PRIMARY KEY,
      org_id TEXT NOT NULL,
      incident_id TEXT,
      alert_id TEXT,
      type TEXT NOT NULL,
      title TEXT NOT NULL,
      content TEXT NOT NULL,
      sha256 TEXT,
      collected_by TEXT NOT NULL,
      created_at TEXT NOT NULL,
      FOREIGN KEY (org_id) REFERENCES organizations(id)
    );

    CREATE TABLE IF NOT EXISTS threat_intelligence (
      id TEXT PRIMARY KEY,
      org_id TEXT NOT NULL,
      ioc_type TEXT NOT NULL,
      indicator TEXT NOT NULL,
      classification TEXT NOT NULL,
      confidence INTEGER NOT NULL,
      provider_source TEXT NOT NULL,
      reputation_status TEXT NOT NULL,
      mitre_techniques_json TEXT NOT NULL DEFAULT '[]',
      context TEXT NOT NULL,
      related_incident_id TEXT,
      is_demo INTEGER NOT NULL DEFAULT 1,
      last_seen_at TEXT NOT NULL,
      created_at TEXT NOT NULL,
      FOREIGN KEY (org_id) REFERENCES organizations(id)
    );

    CREATE TABLE IF NOT EXISTS vulnerabilities (
      id TEXT PRIMARY KEY,
      org_id TEXT NOT NULL,
      cve_id TEXT NOT NULL,
      title TEXT NOT NULL,
      cvss_score REAL NOT NULL,
      epss_score REAL NOT NULL,
      cisa_kev INTEGER NOT NULL DEFAULT 0,
      asset_hostname TEXT NOT NULL,
      asset_criticality TEXT NOT NULL,
      internet_exposed INTEGER NOT NULL DEFAULT 0,
      exploitability TEXT NOT NULL,
      business_risk_score REAL NOT NULL,
      status TEXT NOT NULL DEFAULT 'open',
      remediation TEXT NOT NULL,
      is_demo INTEGER NOT NULL DEFAULT 1,
      published_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      FOREIGN KEY (org_id) REFERENCES organizations(id)
    );

    CREATE TABLE IF NOT EXISTS ai_investigations (
      id TEXT PRIMARY KEY,
      org_id TEXT NOT NULL,
      user_id TEXT NOT NULL,
      module TEXT NOT NULL,
      prompt_summary TEXT NOT NULL,
      response_json TEXT NOT NULL,
      evidence_refs_json TEXT NOT NULL DEFAULT '[]',
      model_used TEXT NOT NULL,
      provider_mode TEXT NOT NULL,
      created_at TEXT NOT NULL,
      FOREIGN KEY (org_id) REFERENCES organizations(id)
    );

    CREATE TABLE IF NOT EXISTS response_workflows (
      id TEXT PRIMARY KEY,
      org_id TEXT NOT NULL,
      alert_id TEXT,
      incident_id TEXT,
      action_type TEXT NOT NULL,
      target TEXT NOT NULL,
      rationale TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'pending_approval',
      requested_by TEXT NOT NULL,
      approved_by TEXT,
      decision_note TEXT,
      created_at TEXT NOT NULL,
      decided_at TEXT,
      FOREIGN KEY (org_id) REFERENCES organizations(id)
    );

    CREATE TABLE IF NOT EXISTS knowledge_documents (
      id TEXT PRIMARY KEY,
      org_id TEXT NOT NULL,
      title TEXT NOT NULL,
      category TEXT NOT NULL,
      content TEXT NOT NULL,
      tags_json TEXT NOT NULL DEFAULT '[]',
      source TEXT NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      FOREIGN KEY (org_id) REFERENCES organizations(id)
    );

    CREATE TABLE IF NOT EXISTS reports (
      id TEXT PRIMARY KEY,
      org_id TEXT NOT NULL,
      title TEXT NOT NULL,
      report_type TEXT NOT NULL,
      data_source_label TEXT NOT NULL,
      generated_by TEXT NOT NULL,
      summary TEXT NOT NULL,
      payload_json TEXT NOT NULL,
      created_at TEXT NOT NULL,
      FOREIGN KEY (org_id) REFERENCES organizations(id)
    );

    CREATE TABLE IF NOT EXISTS audit_logs (
      id TEXT PRIMARY KEY,
      org_id TEXT NOT NULL,
      user_id TEXT,
      user_email TEXT NOT NULL,
      action TEXT NOT NULL,
      resource_type TEXT NOT NULL,
      resource_id TEXT,
      outcome TEXT NOT NULL,
      ip_address TEXT,
      details_json TEXT NOT NULL DEFAULT '{}',
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS system_settings (
      org_id TEXT PRIMARY KEY,
      llm_provider TEXT NOT NULL DEFAULT 'gemini',
      local_llm_url TEXT NOT NULL DEFAULT '',
      local_llm_model TEXT NOT NULL DEFAULT 'llama3.1:8b-instruct',
      threat_intel_provider TEXT NOT NULL DEFAULT 'unconfigured',
      retention_days INTEGER NOT NULL DEFAULT 90,
      deployment_mode TEXT NOT NULL DEFAULT 'on_premises',
      demo_mode_enabled INTEGER NOT NULL DEFAULT 1,
      updated_at TEXT NOT NULL,
      FOREIGN KEY (org_id) REFERENCES organizations(id)
    );

    CREATE INDEX IF NOT EXISTS idx_events_org_ts ON security_events(org_id, timestamp DESC);
    CREATE INDEX IF NOT EXISTS idx_events_severity ON security_events(org_id, severity);
    CREATE INDEX IF NOT EXISTS idx_alerts_org_status ON alerts(org_id, status, severity);
    CREATE INDEX IF NOT EXISTS idx_incidents_org_status ON incidents(org_id, status);
    CREATE INDEX IF NOT EXISTS idx_audit_org_ts ON audit_logs(org_id, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_ti_org_indicator ON threat_intelligence(org_id, indicator);
    CREATE INDEX IF NOT EXISTS idx_vuln_org_risk ON vulnerabilities(org_id, business_risk_score DESC);
  `);
}
