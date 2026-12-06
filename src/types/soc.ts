export type NavModuleId =
  | 'overview'
  | 'monitoring'
  | 'alerts'
  | 'incidents'
  | 'copilot'
  | 'threat-intel'
  | 'network'
  | 'ids'
  | 'phishing'
  | 'malware'
  | 'vulnerabilities'
  | 'logs'
  | 'integrations'
  | 'reports'
  | 'knowledge'
  | 'users'
  | 'audit'
  | 'settings';

export interface Organization {
  id: string;
  name: string;
  sector: string;
  deployment_mode?: string;
}

export interface AuthUser {
  id: string;
  email: string;
  fullName: string;
  roleName: string;
  orgId: string;
  permissions: string[];
}

export interface SecurityEvent {
  id: string;
  org_id: string;
  source_siem: string;
  source_type: string;
  event_code: string | null;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  category: string;
  host: string;
  source_ip: string | null;
  destination_ip: string | null;
  username: string | null;
  message: string;
  raw_log: string;
  mitre_technique: string | null;
  is_demo: number;
  timestamp: string;
}

export interface AiAssessment {
  summary: string;
  evidence: string[];
  confidence: number;
  falsePositiveLikelihood: string;
  recommendedAction: string;
  analyzedAt: string;
  modelUsed?: string;
}

export interface AlertRecord {
  id: string;
  org_id: string;
  title: string;
  description: string;
  source_siem: string;
  rule_id: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  priority: string;
  status: string;
  affected_host: string;
  source_ip: string | null;
  destination_ip: string | null;
  mitre_technique: string | null;
  assigned_to_user_id: string | null;
  duplicate_count: number;
  correlated_alert_ids_json: string;
  ai_assessment_json: string | null;
  is_demo: number;
  detected_at: string;
  updated_at: string;
}

export interface IncidentTimelineItem {
  id: string;
  timestamp: string;
  actor: string;
  action: string;
  type: string;
}

export interface IncidentRecord {
  id: string;
  org_id: string;
  incident_number: string;
  title: string;
  description: string;
  severity: string;
  status: 'New' | 'Investigating' | 'Contained' | 'Resolved' | 'Closed';
  lead_analyst: string | null;
  affected_assets_json: string;
  mitre_techniques_json: string;
  related_alert_ids_json: string;
  timeline_json: string;
  resolution_notes: string;
  is_demo: number;
  created_at: string;
  updated_at: string;
}

export interface EvidenceRecord {
  id: string;
  incident_id: string | null;
  type: string;
  title: string;
  content: string;
  sha256: string | null;
  collected_by: string;
  created_at: string;
}

export interface SiemIntegration {
  id: string;
  org_id: string;
  provider: 'wazuh' | 'splunk' | 'sentinel' | 'suricata' | 'zeek';
  display_name: string;
  mode: 'demo' | 'live';
  config_json: string;
  health_status: string;
  agent_count: number;
  events_ingested: number;
  last_sync_at: string | null;
  last_error: string | null;
  updated_at: string;
}

export interface ThreatIndicator {
  id: string;
  ioc_type: string;
  indicator: string;
  classification: string;
  confidence: number;
  provider_source: string;
  reputation_status: string;
  mitre_techniques_json: string;
  context: string;
  related_incident_id: string | null;
  is_demo: number;
  last_seen_at: string;
}

export interface VulnerabilityRecord {
  id: string;
  cve_id: string;
  title: string;
  cvss_score: number;
  epss_score: number;
  cisa_kev: number;
  asset_hostname: string;
  asset_criticality: string;
  internet_exposed: number;
  exploitability: string;
  business_risk_score: number;
  status: string;
  remediation: string;
  is_demo: number;
  published_at: string;
}

export interface ResponseWorkflow {
  id: string;
  alert_id: string | null;
  incident_id: string | null;
  action_type: string;
  target: string;
  rationale: string;
  status: 'pending_approval' | 'approved' | 'rejected';
  requested_by: string;
  approved_by: string | null;
  decision_note: string | null;
  created_at: string;
  decided_at: string | null;
}

export interface KnowledgeDoc {
  id: string;
  title: string;
  category: string;
  content: string;
  tags_json: string;
  source: string;
  updated_at: string;
}

export interface ReportRecord {
  id: string;
  title: string;
  report_type: string;
  data_source_label: string;
  generated_by: string;
  summary: string;
  payload_json: string;
  created_at: string;
}

export interface AuditLogRecord {
  id: string;
  user_email: string;
  action: string;
  resource_type: string;
  resource_id: string | null;
  outcome: 'success' | 'denied' | 'error';
  ip_address: string | null;
  details_json: string;
  created_at: string;
}
