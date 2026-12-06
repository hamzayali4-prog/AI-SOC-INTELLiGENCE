-- AI SOC INTELLIGENCE — Initial PostgreSQL Migration (On-Premises Production Schema)

CREATE TABLE IF NOT EXISTS organizations (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  sector TEXT NOT NULL,
  deployment_mode TEXT NOT NULL DEFAULT 'on_premises',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS roles (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  permissions_json JSONB NOT NULL,
  description TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES organizations(id),
  email TEXT NOT NULL UNIQUE,
  full_name TEXT NOT NULL,
  role_id TEXT NOT NULL REFERENCES roles(id),
  password_hash TEXT,
  mfa_enabled BOOLEAN NOT NULL DEFAULT FALSE,
  mfa_secret TEXT,
  status TEXT NOT NULL DEFAULT 'active',
  last_login_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS siem_integrations (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES organizations(id),
  provider TEXT NOT NULL,
  display_name TEXT NOT NULL,
  mode TEXT NOT NULL DEFAULT 'demo',
  config_json JSONB NOT NULL,
  encrypted_secret TEXT,
  health_status TEXT NOT NULL DEFAULT 'simulated',
  agent_count INTEGER NOT NULL DEFAULT 0,
  events_ingested INTEGER NOT NULL DEFAULT 0,
  last_sync_at TIMESTAMPTZ,
  last_error TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS endpoints (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES organizations(id),
  hostname TEXT NOT NULL,
  ip_address INET NOT NULL,
  os TEXT NOT NULL,
  agent_version TEXT NOT NULL,
  criticality TEXT NOT NULL,
  exposure TEXT NOT NULL,
  risk_score INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'online',
  last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  source_mode TEXT NOT NULL DEFAULT 'DEMO'
);

CREATE TABLE IF NOT EXISTS security_events (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES organizations(id),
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
  is_demo BOOLEAN NOT NULL DEFAULT TRUE,
  timestamp TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS alerts (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES organizations(id),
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
  assigned_to_user_id TEXT REFERENCES users(id),
  duplicate_count INTEGER NOT NULL DEFAULT 1,
  correlated_alert_ids_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  ai_assessment_json JSONB,
  is_demo BOOLEAN NOT NULL DEFAULT TRUE,
  detected_at TIMESTAMPTZ NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS incidents (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES organizations(id),
  incident_number TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL,
  description TEXT NOT NULL,
  severity TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'New',
  assigned_to_user_id TEXT REFERENCES users(id),
  lead_analyst TEXT,
  affected_assets_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  mitre_techniques_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  related_alert_ids_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  timeline_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  resolution_notes TEXT DEFAULT '',
  is_demo BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS evidence (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES organizations(id),
  incident_id TEXT REFERENCES incidents(id),
  alert_id TEXT REFERENCES alerts(id),
  type TEXT NOT NULL,
  title TEXT NOT NULL,
  content TEXT NOT NULL,
  sha256 TEXT,
  collected_by TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS threat_intelligence (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES organizations(id),
  ioc_type TEXT NOT NULL,
  indicator TEXT NOT NULL,
  classification TEXT NOT NULL,
  confidence INTEGER NOT NULL,
  provider_source TEXT NOT NULL,
  reputation_status TEXT NOT NULL,
  mitre_techniques_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  context TEXT NOT NULL,
  related_incident_id TEXT REFERENCES incidents(id),
  is_demo BOOLEAN NOT NULL DEFAULT TRUE,
  last_seen_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS vulnerabilities (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES organizations(id),
  cve_id TEXT NOT NULL,
  title TEXT NOT NULL,
  cvss_score REAL NOT NULL,
  epss_score REAL NOT NULL,
  cisa_kev BOOLEAN NOT NULL DEFAULT FALSE,
  asset_hostname TEXT NOT NULL,
  asset_criticality TEXT NOT NULL,
  internet_exposed BOOLEAN NOT NULL DEFAULT FALSE,
  exploitability TEXT NOT NULL,
  business_risk_score REAL NOT NULL,
  status TEXT NOT NULL DEFAULT 'open',
  remediation TEXT NOT NULL,
  is_demo BOOLEAN NOT NULL DEFAULT TRUE,
  published_at TEXT NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS ai_investigations (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES organizations(id),
  user_id TEXT NOT NULL REFERENCES users(id),
  module TEXT NOT NULL,
  prompt_summary TEXT NOT NULL,
  response_json JSONB NOT NULL,
  evidence_refs_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  model_used TEXT NOT NULL,
  provider_mode TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS response_workflows (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES organizations(id),
  alert_id TEXT REFERENCES alerts(id),
  incident_id TEXT REFERENCES incidents(id),
  action_type TEXT NOT NULL,
  target TEXT NOT NULL,
  rationale TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending_approval',
  requested_by TEXT NOT NULL,
  approved_by TEXT,
  decision_note TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  decided_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS knowledge_documents (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES organizations(id),
  title TEXT NOT NULL,
  category TEXT NOT NULL,
  content TEXT NOT NULL,
  tags_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  source TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS reports (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES organizations(id),
  title TEXT NOT NULL,
  report_type TEXT NOT NULL,
  data_source_label TEXT NOT NULL,
  generated_by TEXT NOT NULL,
  summary TEXT NOT NULL,
  payload_json JSONB NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS audit_logs (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES organizations(id),
  user_id TEXT,
  user_email TEXT NOT NULL,
  action TEXT NOT NULL,
  resource_type TEXT NOT NULL,
  resource_id TEXT,
  outcome TEXT NOT NULL,
  ip_address TEXT,
  details_json JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS system_settings (
  org_id TEXT PRIMARY KEY REFERENCES organizations(id),
  llm_provider TEXT NOT NULL DEFAULT 'gemini',
  local_llm_url TEXT NOT NULL DEFAULT '',
  local_llm_model TEXT NOT NULL DEFAULT 'llama3.1:8b-instruct',
  threat_intel_provider TEXT NOT NULL DEFAULT 'unconfigured',
  retention_days INTEGER NOT NULL DEFAULT 180,
  deployment_mode TEXT NOT NULL DEFAULT 'on_premises',
  demo_mode_enabled BOOLEAN NOT NULL DEFAULT TRUE,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_pg_events_org_ts ON security_events(org_id, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_pg_alerts_org_status ON alerts(org_id, status, severity);
CREATE INDEX IF NOT EXISTS idx_pg_incidents_org_status ON incidents(org_id, status);
CREATE INDEX IF NOT EXISTS idx_pg_audit_org_ts ON audit_logs(org_id, created_at DESC);
