import { db } from './database.ts';

export const ROLES = [
  {
    id: 'role_admin',
    name: 'Administrator',
    description: 'Full platform configuration, RBAC user administration, SIEM secret management, and system settings.',
    permissions: [
      'dashboard:read', 'events:read', 'alerts:read', 'alerts:triage', 'incidents:read',
      'incidents:write', 'ai:use', 'threat_intel:read', 'threat_intel:write',
      'ml_ids:read', 'network:read', 'phishing:analyze', 'malware:analyze',
      'vulnerabilities:read', 'vulnerabilities:write', 'integrations:read',
      'integrations:write', 'reports:read', 'reports:generate', 'knowledge:read',
      'knowledge:write', 'workflows:request', 'workflows:approve', 'users:read',
      'users:write', 'audit:read', 'settings:write', 'orgs:switch'
    ],
  },
  {
    id: 'role_soc_manager',
    name: 'SOC Manager',
    description: 'Oversees SOC operations, incident escalations, workflow approvals, reports, and analyst assignments.',
    permissions: [
      'dashboard:read', 'events:read', 'alerts:read', 'alerts:triage', 'incidents:read',
      'incidents:write', 'ai:use', 'threat_intel:read', 'threat_intel:write',
      'ml_ids:read', 'network:read', 'phishing:analyze', 'malware:analyze',
      'vulnerabilities:read', 'vulnerabilities:write', 'integrations:read',
      'reports:read', 'reports:generate', 'knowledge:read', 'knowledge:write',
      'workflows:request', 'workflows:approve', 'users:read', 'audit:read'
    ],
  },
  {
    id: 'role_l3',
    name: 'SOC Analyst L3',
    description: 'Senior threat hunter, malware/phishing investigator, incident lead, and response requester.',
    permissions: [
      'dashboard:read', 'events:read', 'alerts:read', 'alerts:triage', 'incidents:read',
      'incidents:write', 'ai:use', 'threat_intel:read', 'threat_intel:write',
      'ml_ids:read', 'network:read', 'phishing:analyze', 'malware:analyze',
      'vulnerabilities:read', 'integrations:read', 'reports:read', 'reports:generate',
      'knowledge:read', 'knowledge:write', 'workflows:request'
    ],
  },
  {
    id: 'role_l2',
    name: 'SOC Analyst L2',
    description: 'Incident responder handling alert escalation, timeline forensics, and phishing investigation.',
    permissions: [
      'dashboard:read', 'events:read', 'alerts:read', 'alerts:triage', 'incidents:read',
      'incidents:write', 'ai:use', 'threat_intel:read', 'ml_ids:read', 'network:read',
      'phishing:analyze', 'vulnerabilities:read', 'integrations:read', 'reports:read',
      'knowledge:read', 'workflows:request'
    ],
  },
  {
    id: 'role_l1',
    name: 'SOC Analyst L1',
    description: 'Frontline alert triage, log inspection, and initial incident escalation.',
    permissions: [
      'dashboard:read', 'events:read', 'alerts:read', 'alerts:triage', 'incidents:read',
      'ai:use', 'threat_intel:read', 'network:read', 'knowledge:read', 'workflows:request'
    ],
  },
  {
    id: 'role_auditor',
    name: 'Read-only Auditor',
    description: 'Compliance and governance auditor with read-only access to dashboards, incidents, reports, and audit logs.',
    permissions: [
      'dashboard:read', 'events:read', 'alerts:read', 'incidents:read', 'threat_intel:read',
      'vulnerabilities:read', 'integrations:read', 'reports:read', 'knowledge:read', 'audit:read'
    ],
  },
];

function hoursAgo(h: number): string {
  return new Date(Date.now() - h * 3600 * 1000).toISOString();
}

function minsAgo(m: number): string {
  return new Date(Date.now() - m * 60 * 1000).toISOString();
}

export function seedInitialData(): void {
  const existingOrg = db.prepare('SELECT id FROM organizations LIMIT 1').get();
  if (existingOrg) {
    return;
  }

  const now = new Date().toISOString();

  // 1. Seed Roles
  const insertRole = db.prepare(
    'INSERT OR IGNORE INTO roles (id, name, permissions_json, description) VALUES (?, ?, ?, ?)'
  );
  for (const r of ROLES) {
    insertRole.run(r.id, r.name, JSON.stringify(r.permissions), r.description);
  }

  // 2. Seed Organizations
  const insertOrg = db.prepare(
    'INSERT INTO organizations (id, name, sector, deployment_mode, created_at) VALUES (?, ?, ?, ?, ?)'
  );
  insertOrg.run('org_meridian', 'Meridian Financial Bank', 'Banking & Financial Services', 'on_premises', now);
  insertOrg.run('org_nordic_telco', 'Nordic Telecom Core', 'Telecommunications & Critical Infra', 'on_premises', now);

  // 3. Seed System Settings
  const insertSettings = db.prepare(
    `INSERT INTO system_settings (org_id, llm_provider, local_llm_url, local_llm_model, threat_intel_provider, retention_days, deployment_mode, demo_mode_enabled, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );
  insertSettings.run('org_meridian', 'gemini', '', 'llama3.1:8b-instruct', 'unconfigured', 180, 'on_premises', 1, now);
  insertSettings.run('org_nordic_telco', 'gemini', '', 'llama3.1:8b-instruct', 'unconfigured', 90, 'on_premises', 1, now);

  // 4. Seed Roster Users (pending_invite with no passwords; Admin claims credentials during first-run setup)
  const insertUser = db.prepare(
    `INSERT INTO users (id, org_id, email, full_name, role_id, password_hash, mfa_enabled, status, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );
  insertUser.run('usr_mgr_1', 'org_meridian', 'elena.vance@meridian-soc.local', 'Elena Vance', 'role_soc_manager', null, 1, 'pending_activation', now, now);
  insertUser.run('usr_l3_1', 'org_meridian', 'marcus.chen@meridian-soc.local', 'Marcus Chen', 'role_l3', null, 1, 'pending_activation', now, now);
  insertUser.run('usr_l2_1', 'org_meridian', 'priya.nair@meridian-soc.local', 'Priya Nair', 'role_l2', null, 0, 'pending_activation', now, now);
  insertUser.run('usr_l1_1', 'org_meridian', 'david.okafor@meridian-soc.local', 'David Okafor', 'role_l1', null, 0, 'pending_activation', now, now);
  insertUser.run('usr_aud_1', 'org_meridian', 'compliance.audit@meridian-soc.local', 'Sarah Lindqvist', 'role_auditor', null, 1, 'pending_activation', now, now);
  insertUser.run('usr_telco_mgr', 'org_nordic_telco', 'soren.berg@nordic-soc.local', 'Soren Berg', 'role_soc_manager', null, 1, 'pending_activation', now, now);

  // 5. Seed SIEM Integrations (Explicit DEMO mode until user configures real endpoints)
  const insertSiem = db.prepare(
    `INSERT INTO siem_integrations (id, org_id, provider, display_name, mode, config_json, health_status, agent_count, events_ingested, last_sync_at, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );
  insertSiem.run(
    'siem_wazuh_1',
    'org_meridian',
    'wazuh',
    'Wazuh Core Cluster (On-Prem)',
    'demo',
    JSON.stringify({ apiUrl: 'https://wazuh-mgr.internal:55000', username: 'wazuh-wui', verifySsl: true, requiredPermissions: ['agents:read', 'alerts:read', 'security:read'] }),
    'simulated',
    148,
    42810,
    minsAgo(2),
    now,
    now
  );
  insertSiem.run(
    'siem_splunk_1',
    'org_meridian',
    'splunk',
    'Splunk Enterprise Indexer',
    'demo',
    JSON.stringify({ managementUrl: 'https://splunk-idx.internal:8089', hecUrl: 'https://splunk-hec.internal:8088', index: 'sec_events', requiredPermissions: ['search', 'list_inputs', 'indexes_list'] }),
    'simulated',
    0,
    29450,
    minsAgo(4),
    now,
    now
  );
  insertSiem.run(
    'siem_sentinel_1',
    'org_meridian',
    'sentinel',
    'Microsoft Sentinel (Hybrid Bridge)',
    'demo',
    JSON.stringify({ tenantId: 'demo-tenant-placeholder', clientId: 'demo-app-client', workspaceId: 'demo-law-workspace', resourceGroup: 'rg-secops-prod', subscriptionId: 'demo-sub-id', requiredPermissions: ['Microsoft.SecurityInsights/incidents/read', 'Microsoft.OperationalInsights/workspaces/query/read'] }),
    'simulated',
    0,
    11240,
    minsAgo(7),
    now,
    now
  );
  insertSiem.run(
    'siem_suricata_1',
    'org_meridian',
    'suricata',
    'Suricata IDS Perimeter Sensor',
    'demo',
    JSON.stringify({ eveLogPath: '/var/log/suricata/eve.json', sensorInterface: 'eth0-span', ruleset: 'ET Open + Emerging Financial' }),
    'simulated',
    6,
    18920,
    minsAgo(1),
    now,
    now
  );
  insertSiem.run(
    'siem_zeek_1',
    'org_meridian',
    'zeek',
    'Zeek Network Metadata Sensor',
    'demo',
    JSON.stringify({ logStream: 'zeek-conn-dns-ssl', clusterNodes: 4, protocolAnalyzers: ['HTTP', 'DNS', 'TLS', 'SMB', 'Kerberos'] }),
    'simulated',
    4,
    24100,
    minsAgo(1),
    now,
    now
  );
  insertSiem.run(
    'siem_wazuh_telco',
    'org_nordic_telco',
    'wazuh',
    'Wazuh Telecom Edge Cluster',
    'demo',
    JSON.stringify({ apiUrl: 'https://wazuh.nordic.internal:55000', username: 'wazuh-api', verifySsl: true }),
    'simulated',
    312,
    68400,
    minsAgo(3),
    now,
    now
  );

  // 6. Seed Endpoints
  const insertEndpoint = db.prepare(
    `INSERT INTO endpoints (id, org_id, hostname, ip_address, os, agent_version, criticality, exposure, risk_score, status, last_seen_at, source_mode)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );
  const endpoints = [
    ['ep_1', 'org_meridian', 'FIN-DC-01.meridian.local', '10.14.2.10', 'Windows Server 2022', 'Wazuh 4.9.0', 'critical', 'internal', 91, 'online', minsAgo(1), 'DEMO'],
    ['ep_2', 'org_meridian', 'SWIFT-GW-02.meridian.local', '10.14.8.24', 'RHEL 9.4', 'Wazuh 4.9.0', 'critical', 'restricted', 76, 'online', minsAgo(2), 'DEMO'],
    ['ep_3', 'org_meridian', 'EDGE-VPN-01.meridian.local', '198.51.100.12', 'Ubuntu 24.04 LTS', 'Wazuh 4.9.0', 'high', 'internet', 84, 'online', minsAgo(1), 'DEMO'],
    ['ep_4', 'org_meridian', 'TREASURY-WS-19.meridian.local', '10.18.41.109', 'Windows 11 Enterprise', 'Wazuh 4.9.0', 'high', 'internal', 68, 'online', minsAgo(3), 'DEMO'],
    ['ep_5', 'org_meridian', 'CORE-DB-03.meridian.local', '10.14.5.33', 'RHEL 9.4', 'Wazuh 4.9.0', 'critical', 'restricted', 42, 'online', minsAgo(2), 'DEMO'],
    ['ep_6', 'org_meridian', 'DEV-CI-07.meridian.local', '10.22.9.45', 'Ubuntu 22.04 LTS', 'Wazuh 4.8.2', 'medium', 'internal', 54, 'degraded', minsAgo(14), 'DEMO'],
    ['ep_t1', 'org_nordic_telco', 'BGP-CORE-RTR01.nordic.local', '10.90.1.5', 'Debian 12', 'Wazuh 4.9.0', 'critical', 'internet', 79, 'online', minsAgo(2), 'DEMO'],
  ];
  for (const ep of endpoints) {
    insertEndpoint.run(...ep);
  }

  // 7. Seed Security Events (including Windows Event IDs 4624, 4625, Linux sshd, Suricata, Zeek, Splunk, Sentinel)
  const insertEvent = db.prepare(
    `INSERT INTO security_events (id, org_id, source_siem, source_type, event_code, severity, category, host, source_ip, destination_ip, username, message, raw_log, mitre_technique, is_demo, timestamp, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)`
  );
  const events = [
    ['evt_1', 'org_meridian', 'Wazuh', 'windows_event', '4625', 'high', 'Authentication', 'FIN-DC-01.meridian.local', '185.220.101.44', '10.14.2.10', 'svc_treasury_sync', 'Repeated failed Kerberos/NTLM logon attempts (Event ID 4625) — 38 failures in 180s', '2026-12-06T17:58:12Z WinEventLog:Security EventCode=4625 AccountName=svc_treasury_sync SourceNetworkAddress=185.220.101.44 LogonType=3 FailureReason=0xC000006A SubStatus=0xC000006A', 'T1110', minsAgo(14), now],
    ['evt_2', 'org_meridian', 'Wazuh', 'windows_event', '4624', 'medium', 'Authentication', 'FIN-DC-01.meridian.local', '10.18.41.109', '10.14.2.10', 'svc_treasury_sync', 'Successful privileged network logon (Event ID 4624) following prior brute-force sequence', '2026-12-06T18:01:04Z WinEventLog:Security EventCode=4624 AccountName=svc_treasury_sync SourceNetworkAddress=10.18.41.109 LogonType=3 AuthenticationPackage=Negotiate', 'T1078', minsAgo(11), now],
    ['evt_3', 'org_meridian', 'Suricata', 'suricata', 'SID:2034812', 'critical', 'Command & Control', 'TREASURY-WS-19.meridian.local', '10.18.41.109', '91.214.124.88', 'j.harrison', 'ET MALWARE Possible Cobalt Strike HTTP Beacon Profile Detected on outbound TLS/443', '{"timestamp":"2026-12-06T18:04:19Z","event_type":"alert","src_ip":"10.18.41.109","dest_ip":"91.214.124.88","dest_port":443,"proto":"TCP","alert":{"signature_id":2034812,"signature":"ET MALWARE Possible Cobalt Strike HTTP Beacon","severity":1}}', 'T1071.001', minsAgo(8), now],
    ['evt_4', 'org_meridian', 'Zeek', 'zeek', 'CONN-ANOM', 'high', 'Network Exfiltration', 'SWIFT-GW-02.meridian.local', '10.14.8.24', '45.155.205.71', 'root', 'Unusual outbound encrypted transfer (184 MB) over non-standard port 8443 from SWIFT gateway', 'ts=1796580120.44 uid=C9xKp23 id.orig_h=10.14.8.24 id.orig_p=51422 id.resp_h=45.155.205.71 id.resp_p=8443 proto=tcp service=ssl orig_bytes=192937984 resp_bytes=14280 conn_state=SF', 'T1041', minsAgo(19), now],
    ['evt_5', 'org_meridian', 'Splunk', 'linux_auth', 'SSHD-FAIL', 'high', 'Authentication', 'EDGE-VPN-01.meridian.local', '193.142.146.39', '198.51.100.12', 'admin', 'Linux sshd dictionary attack: 112 invalid user attempts across root/ubuntu/opsadmin', 'Dec  6 17:42:08 EDGE-VPN-01 sshd[24912]: Failed password for invalid user opsadmin from 193.142.146.39 port 49210 ssh2', 'T1110.001', minsAgo(30), now],
    ['evt_6', 'org_meridian', 'Sentinel', 'sentinel', 'AAD-RISKY', 'medium', 'Identity', 'EDGE-VPN-01.meridian.local', '104.244.73.92', '198.51.100.12', 'a.kowalski', 'Impossible travel sign-in flagged by Sentinel Identity Protection (Zurich -> Singapore in 19m)', '{"IncidentId":"SENT-8841","Provider":"AzureADIdentityProtection","UserPrincipalName":"a.kowalski@meridian-bank.example","IPAddress":"104.244.73.92","RiskLevel":"medium"}', 'T1078.004', minsAgo(45), now],
    ['evt_7', 'org_meridian', 'Wazuh', 'windows_event', '4688', 'critical', 'Execution', 'TREASURY-WS-19.meridian.local', '10.18.41.109', '10.18.41.109', 'j.harrison', 'Encoded PowerShell execution launched from Microsoft Outlook child process', '2026-12-06T17:55:00Z WinEventLog:Security EventCode=4688 ParentProcessName=OUTLOOK.EXE NewProcessName=powershell.exe CommandLine=powershell.exe -NoP -NonI -W Hidden -Enc JABzAD0ATgBlAHcALQBPAGIAagBlAGMAdAA...', 'T1059.001', minsAgo(17), now],
    ['evt_8', 'org_meridian', 'Wazuh', 'firewall', 'FW-DENY', 'low', 'Reconnaissance', 'EDGE-VPN-01.meridian.local', '45.95.147.200', '198.51.100.12', 'N/A', 'Perimeter firewall blocked SYN port scan targeting TCP 22, 445, 3389, 5432', 'Dec  6 17:15:11 FW-EDGE-01 kernel: [UFW BLOCK] IN=eth0 SRC=45.95.147.200 DST=198.51.100.12 PROTO=TCP DPT=3389 SYN', 'T1046', minsAgo(55), now],
    ['evt_9', 'org_meridian', 'Splunk', 'syslog', 'SUDO-ESC', 'medium', 'Privilege Escalation', 'DEV-CI-07.meridian.local', '10.22.9.45', '10.22.9.45', 'ci-runner', 'Unexpected sudoers modification check triggered on build runner', 'Dec  6 16:50:22 DEV-CI-07 sudo: ci-runner : TTY=pts/1 ; PWD=/home/ci-runner ; USER=root ; COMMAND=/usr/bin/tee -a /etc/sudoers.d/deploy', 'T1548.003', hoursAgo(1.5), now],
    ['evt_10', 'org_meridian', 'Wazuh', 'windows_event', '4624', 'info', 'Authentication', 'CORE-DB-03.meridian.local', '10.14.5.12', '10.14.5.33', 'svc_backup', 'Scheduled nightly backup service account logon verified from backup bastion', '2026-12-06T15:00:02Z WinEventLog:Security EventCode=4624 AccountName=svc_backup SourceNetworkAddress=10.14.5.12 LogonType=3', null, hoursAgo(3), now],
    ['evt_t1', 'org_nordic_telco', 'Wazuh', 'linux_auth', 'BGP-PEER', 'high', 'Network', 'BGP-CORE-RTR01.nordic.local', '194.26.135.12', '10.90.1.5', 'netops', 'Unauthorized SSH login attempt on BGP core routing host', 'Dec 6 17:50:00 BGP-CORE-RTR01 sshd[1901]: Failed password for netops from 194.26.135.12', 'T1110', minsAgo(20), now],
  ];
  for (const ev of events) {
    insertEvent.run(...ev);
  }

  // 8. Seed Alerts
  const insertAlert = db.prepare(
    `INSERT INTO alerts (id, org_id, title, description, source_siem, rule_id, severity, priority, status, affected_host, source_ip, destination_ip, mitre_technique, duplicate_count, correlated_alert_ids_json, ai_assessment_json, is_demo, detected_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)`
  );
  const alerts = [
    [
      'al_1001', 'org_meridian',
      'Potential Cobalt Strike C2 Beaconing from Treasury Workstation',
      'Suricata detected periodic HTTPS beacons to uncategorized external host 91.214.124.88 shortly after an encoded PowerShell process spawned from OUTLOOK.EXE.',
      'Suricata', 'SUR-2034812', 'critical', 'P1', 'investigating',
      'TREASURY-WS-19.meridian.local', '10.18.41.109', '91.214.124.88', 'T1071.001',
      3, JSON.stringify(['al_1002']),
      JSON.stringify({
        summary: 'DEMO AI Baseline: Correlated Outlook->PowerShell execution (Event 4688) followed within 9 minutes by periodic HTTPS outbound traffic to 91.214.124.88.',
        evidence: ['Event evt_7: OUTLOOK.EXE spawned powershell.exe -Enc', 'Event evt_3: Suricata SID 2034812 outbound TLS beacon'],
        confidence: 89,
        falsePositiveLikelihood: 'Low',
        recommendedAction: 'Escalate to Incident INC-2026-0412, preserve volatile memory on TREASURY-WS-19, and request analyst approval for endpoint isolation.',
        analyzedAt: minsAgo(6)
      }),
      minsAgo(8), now
    ],
    [
      'al_1002', 'org_meridian',
      'Encoded PowerShell Spawned by Microsoft Outlook',
      'Windows Process Creation (Event 4688) logged hidden encoded PowerShell command launched by OUTLOOK.EXE under user j.harrison.',
      'Wazuh', 'WAZ-92104', 'critical', 'P1', 'escalated',
      'TREASURY-WS-19.meridian.local', '10.18.41.109', '10.18.41.109', 'T1059.001',
      1, JSON.stringify(['al_1001']),
      JSON.stringify({
        summary: 'DEMO AI Baseline: Macro or malicious attachment execution pattern from mail client.',
        evidence: ['ParentProcessName=OUTLOOK.EXE', 'CommandLine includes -W Hidden -Enc'],
        confidence: 92,
        falsePositiveLikelihood: 'Very Low',
        recommendedAction: 'Decode Base64 payload offline and quarantine original email in mail gateway.',
        analyzedAt: minsAgo(15)
      }),
      minsAgo(17), now
    ],
    [
      'al_1003', 'org_meridian',
      'Brute-Force Authentication Sequence Against Treasury Service Account',
      '38 Windows Event 4625 failures from external Tor exit IP 185.220.101.44 followed by an internal Event 4624 logon on FIN-DC-01.',
      'Wazuh', 'WAZ-60122', 'high', 'P2', 'open',
      'FIN-DC-01.meridian.local', '185.220.101.44', '10.14.2.10', 'T1110',
      5, JSON.stringify([]),
      null,
      minsAgo(12), now
    ],
    [
      'al_1004', 'org_meridian',
      'Anomalous Encrypted Transfer from SWIFT Gateway Segment',
      'Zeek conn.log recorded 184 MB outbound SSL flow over port 8443 to external IP 45.155.205.71 outside scheduled settlement windows.',
      'Zeek', 'ZEEK-EXFIL-09', 'high', 'P2', 'triaged',
      'SWIFT-GW-02.meridian.local', '10.14.8.24', '45.155.205.71', 'T1041',
      2, JSON.stringify([]),
      null,
      minsAgo(19), now
    ],
    [
      'al_1005', 'org_meridian',
      'SSH Dictionary Attack Targeting Edge VPN Bastion',
      'Splunk correlated 112 failed sshd authentication events from 193.142.146.39 in 5 minutes.',
      'Splunk', 'SPL-AUTH-401', 'medium', 'P3', 'open',
      'EDGE-VPN-01.meridian.local', '193.142.146.39', '198.51.100.12', 'T1110.001',
      14, JSON.stringify([]),
      null,
      minsAgo(30), now
    ],
    [
      'al_1006', 'org_meridian',
      'Sentinel Impossible Travel Identity Anomaly',
      'Azure AD / Sentinel flagged rapid geographic transition for user a.kowalski between Zurich and Singapore.',
      'Sentinel', 'SENT-ID-884', 'medium', 'P3', 'open',
      'EDGE-VPN-01.meridian.local', '104.244.73.92', '198.51.100.12', 'T1078.004',
      1, JSON.stringify([]),
      null,
      minsAgo(45), now
    ],
    [
      'al_1007', 'org_meridian',
      'Perimeter Port Scan Blocked on Edge Firewall',
      'Automated TCP SYN sweep across 22, 445, 3389, 5432 dropped by perimeter policy.',
      'Wazuh', 'WAZ-FW-112', 'low', 'P4', 'resolved',
      'EDGE-VPN-01.meridian.local', '45.95.147.200', '198.51.100.12', 'T1046',
      9, JSON.stringify([]),
      null,
      minsAgo(55), now
    ],
    [
      'al_t1', 'org_nordic_telco',
      'Unauthorized SSH Probe on Core BGP Router',
      'Failed SSH authentication bursts targeting netops account on BGP-CORE-RTR01.',
      'Wazuh', 'WAZ-60122', 'high', 'P2', 'open',
      'BGP-CORE-RTR01.nordic.local', '194.26.135.12', '10.90.1.5', 'T1110',
      6, JSON.stringify([]),
      null,
      minsAgo(20), now
    ],
  ];
  for (const al of alerts) {
    insertAlert.run(...al);
  }

  // 9. Seed Incidents
  const insertIncident = db.prepare(
    `INSERT INTO incidents (id, org_id, incident_number, title, description, severity, status, lead_analyst, affected_assets_json, mitre_techniques_json, related_alert_ids_json, timeline_json, resolution_notes, is_demo, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)`
  );
  insertIncident.run(
    'inc_1', 'org_meridian', 'INC-2026-0412',
    'Suspected Phishing-to-C2 Compromise on Treasury Workstation',
    'Correlated chain: Outlook spawned encoded PowerShell on TREASURY-WS-19, followed by periodic outbound HTTPS traffic matching Cobalt Strike beacon timing to 91.214.124.88.',
    'critical', 'Investigating', 'Marcus Chen (L3)',
    JSON.stringify(['TREASURY-WS-19.meridian.local', 'FIN-DC-01.meridian.local']),
    JSON.stringify(['T1566.001', 'T1059.001', 'T1071.001']),
    JSON.stringify(['al_1001', 'al_1002']),
    JSON.stringify([
      { id: 'tl_1', timestamp: minsAgo(17), actor: 'Wazuh SIEM', action: 'Detected Event 4688 (OUTLOOK.EXE -> powershell.exe -Enc)', type: 'telemetry' },
      { id: 'tl_2', timestamp: minsAgo(8), actor: 'Suricata IDS', action: 'Flagged outbound C2 beacon signature SID:2034812 to 91.214.124.88', type: 'telemetry' },
      { id: 'tl_3', timestamp: minsAgo(5), actor: 'Marcus Chen', action: 'Escalated to Investigating; awaiting SOC Manager approval for endpoint isolation workflow', type: 'analyst_note' },
    ]),
    '', hoursAgo(0.3), now
  );
  insertIncident.run(
    'inc_2', 'org_meridian', 'INC-2026-0411',
    'Unscheduled Encrypted Egress from SWIFT Gateway Segment',
    'Zeek flow telemetry identified 184 MB outbound TLS session on port 8443 from SWIFT-GW-02 to external IP 45.155.205.71. Network team verifying whether authorized disaster recovery test occurred.',
    'high', 'New', 'Priya Nair (L2)',
    JSON.stringify(['SWIFT-GW-02.meridian.local']),
    JSON.stringify(['T1041']),
    JSON.stringify(['al_1004']),
    JSON.stringify([
      { id: 'tl_4', timestamp: minsAgo(19), actor: 'Zeek Sensor', action: 'Logged 184 MB outbound conn_state=SF to 45.155.205.71:8443', type: 'telemetry' },
    ]),
    '', hoursAgo(0.4), now
  );
  insertIncident.run(
    'inc_3', 'org_meridian', 'INC-2026-0408',
    'Build Runner Sudoers Policy Drift Investigation',
    'CI runner attempted append to /etc/sudoers.d/deploy. Confirmed authorized infrastructure-as-code pipeline change after ticket verification.',
    'medium', 'Resolved', 'Elena Vance (Manager)',
    JSON.stringify(['DEV-CI-07.meridian.local']),
    JSON.stringify(['T1548.003']),
    JSON.stringify([]),
    JSON.stringify([
      { id: 'tl_5', timestamp: hoursAgo(4), actor: 'Splunk', action: 'Triggered sudoers modification alert', type: 'telemetry' },
      { id: 'tl_6', timestamp: hoursAgo(2), actor: 'Elena Vance', action: 'Verified change request CHG-9921; marked Resolved', type: 'resolution' },
    ]),
    'Verified against approved change ticket CHG-9921. Added CI runner rule exception.', hoursAgo(4), now
  );
  insertIncident.run(
    'inc_t1', 'org_nordic_telco', 'INC-2026-0410',
    'Core BGP Host SSH Brute-Force Attempt',
    'Repeated invalid SSH auth attempts against BGP-CORE-RTR01 from 194.26.135.12.',
    'high', 'Investigating', 'Soren Berg',
    JSON.stringify(['BGP-CORE-RTR01.nordic.local']),
    JSON.stringify(['T1110']),
    JSON.stringify(['al_t1']),
    JSON.stringify([
      { id: 'tl_t1', timestamp: minsAgo(20), actor: 'Wazuh', action: 'SSH brute-force threshold exceeded', type: 'telemetry' }
    ]),
    '', hoursAgo(1), now
  );

  // 10. Seed Evidence
  const insertEvidence = db.prepare(
    `INSERT INTO evidence (id, org_id, incident_id, alert_id, type, title, content, sha256, collected_by, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );
  insertEvidence.run(
    'evd_1', 'org_meridian', 'inc_1', 'al_1002', 'log_snippet',
    'Event 4688 Encoded PowerShell Command Line',
    'ParentProcess: C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE | CommandLine: powershell.exe -NoP -NonI -W Hidden -Enc JABzAD0ATgBlAHcALQBPAGIAagBlAGMAdAA...',
    'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    'Wazuh Collector (DEMO)', minsAgo(15)
  );
  insertEvidence.run(
    'evd_2', 'org_meridian', 'inc_1', 'al_1001', 'ioc',
    'Observed C2 Destination IP Indicator',
    '91.214.124.88:443 (TCP/TLS) — 14 beacon callbacks at 60s jitter interval',
    null,
    'Suricata IDS (DEMO)', minsAgo(7)
  );

  // 11. Seed Threat Intelligence
  const insertTI = db.prepare(
    `INSERT INTO threat_intelligence (id, org_id, ioc_type, indicator, classification, confidence, provider_source, reputation_status, mitre_techniques_json, context, related_incident_id, is_demo, last_seen_at, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)`
  );
  const iocs = [
    ['ti_1', 'org_meridian', 'ip', '91.214.124.88', 'C2 Infrastructure', 88, 'DEMO Baseline Feed', 'known_malicious', JSON.stringify(['T1071.001']), 'Associated with Cobalt Strike HTTPS listener observed in TREASURY-WS-19 alert. External reputation lookup not connected.', 'inc_1', minsAgo(8), now],
    ['ti_2', 'org_meridian', 'ip', '185.220.101.44', 'Anonymization / Brute-Force', 82, 'DEMO Baseline Feed', 'suspicious', JSON.stringify(['T1110', 'T1090.003']), 'Observed targeting svc_treasury_sync across SMB/Kerberos authentication logs.', null, minsAgo(14), now],
    ['ti_3', 'org_meridian', 'ip', '45.155.205.71', 'Suspected Exfiltration Endpoint', 74, 'DEMO Baseline Feed', 'unverified_external', JSON.stringify(['T1041']), 'Destination for 184 MB outbound SSL flow on port 8443 from SWIFT-GW-02. Configure live Threat Intel provider for external verification.', 'inc_2', minsAgo(19), now],
    ['ti_4', 'org_meridian', 'domain', 'cdn-treasury-verify.example', 'Phishing / Credential Harvesting', 91, 'DEMO Baseline Feed', 'known_malicious', JSON.stringify(['T1566.002']), 'Lookalike domain observed in inbound phishing sample targeting treasury analysts.', null, hoursAgo(2), now],
    ['ti_5', 'org_meridian', 'sha256', '4f8b9c2d1e0a3b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c', 'Loader / Dropper Hash', 85, 'DEMO Baseline Feed', 'suspicious', JSON.stringify(['T1204.002']), 'Sample hash extracted from quarantined invoice attachment.', 'inc_1', minsAgo(16), now],
  ];
  for (const ti of iocs) {
    insertTI.run(...ti);
  }

  // 12. Seed Vulnerabilities (Prioritized by Business Risk = CVSS + EPSS + KEV + Criticality + Exposure)
  const insertVuln = db.prepare(
    `INSERT INTO vulnerabilities (id, org_id, cve_id, title, cvss_score, epss_score, cisa_kev, asset_hostname, asset_criticality, internet_exposed, exploitability, business_risk_score, status, remediation, is_demo, published_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)`
  );
  const vulns = [
    ['v_1', 'org_meridian', 'CVE-2024-3400', 'PAN-OS / Edge Gateway Command Injection', 10.0, 0.94, 1, 'EDGE-VPN-01.meridian.local', 'high', 1, 'Active Exploitation (KEV)', 98.5, 'in_remediation', 'Apply vendor hotfix immediately, restrict management interface to internal jump hosts, and inspect telemetry for unauthorized files.', '2024-04-12', now],
    ['v_2', 'org_meridian', 'CVE-2024-38077', 'Windows Remote Desktop Licensing Service RCE', 9.8, 0.87, 1, 'FIN-DC-01.meridian.local', 'critical', 0, 'Functional Exploit Public', 93.2, 'open', 'Install Microsoft cumulative security update and disable RDL service if unused on domain controllers.', '2024-07-09', now],
    ['v_3', 'org_meridian', 'CVE-2024-6387', 'OpenSSH regreSSHion Unauthenticated RCE', 8.1, 0.62, 0, 'EDGE-VPN-01.meridian.local', 'high', 1, 'PoC Available', 84.6, 'open', 'Upgrade OpenSSH to >= 9.8p1 and enforce MFA hardware-key bastion access.', '2024-07-01', now],
    ['v_4', 'org_meridian', 'CVE-2024-21626', 'runc Container Escape via /proc/self/fd', 8.6, 0.31, 0, 'DEV-CI-07.meridian.local', 'medium', 0, 'Local / Authenticated', 61.4, 'open', 'Update containerd and runc runtime packages on CI runners.', '2024-01-31', now],
    ['v_5', 'org_meridian', 'CVE-2023-44487', 'HTTP/2 Rapid Reset Denial of Service', 7.5, 0.78, 1, 'SWIFT-GW-02.meridian.local', 'critical', 0, 'Active Exploitation (KEV)', 77.0, 'mitigated', 'Enforced HTTP/2 stream concurrency limits on internal Nginx reverse proxy.', '2023-10-10', now],
  ];
  for (const v of vulns) {
    insertVuln.run(...v);
  }

  // 13. Seed Controlled Response Workflows (Approval Required — No destructive auto-execution)
  const insertWorkflow = db.prepare(
    `INSERT INTO response_workflows (id, org_id, alert_id, incident_id, action_type, target, rationale, status, requested_by, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );
  insertWorkflow.run(
    'wf_1', 'org_meridian', 'al_1001', 'inc_1', 'recommend_endpoint_isolation',
    'TREASURY-WS-19.meridian.local (10.18.41.109)',
    'Encoded PowerShell spawned by Outlook followed by periodic C2 beaconing to 91.214.124.88. Recommend host network quarantine pending forensic memory capture.',
    'pending_approval', 'Marcus Chen (L3)', minsAgo(5)
  );
  insertWorkflow.run(
    'wf_2', 'org_meridian', 'al_1004', 'inc_2', 'recommend_firewall_block',
    'Outbound TCP/8443 -> 45.155.205.71',
    'Unscheduled 184 MB encrypted transfer from SWIFT gateway. Recommend perimeter egress block pending SWIFT operations confirmation.',
    'pending_approval', 'Priya Nair (L2)', minsAgo(12)
  );

  // 14. Seed Knowledge Base Documents (Approved RAG Sources)
  const insertKB = db.prepare(
    `INSERT INTO knowledge_documents (id, org_id, title, category, content, tags_json, source, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );
  const kbDocs = [
    [
      'kb_1', 'org_meridian', 'MITRE ATT&CK T1110 — Brute Force Investigation Playbook', 'mitre_attck',
      'T1110 (Brute Force) covers password guessing, password spraying (T1110.003), and credential stuffing (T1110.004). Investigation steps: (1) Query Windows Event ID 4625 for failure reason codes (0xC000006A bad password vs 0xC0000064 unknown user) and Linux sshd logs; (2) Correlate any subsequent 4624 successful logon from the same account or subnet; (3) Check source IP against threat intelligence and Tor/VPN lists; (4) Verify MFA challenge logs before resetting credentials.',
      JSON.stringify(['T1110', '4625', '4624', 'brute-force', 'authentication']), 'MITRE ATT&CK + Internal SOC SOP', now, now
    ],
    [
      'kb_2', 'org_meridian', 'Windows Authentication Event IDs 4624 & 4625 Reference', 'playbook',
      'Event ID 4624 indicates a successful account logon. Key LogonTypes: Type 2 (Interactive), Type 3 (Network/SMB/Kerberos), Type 10 (RemoteInteractive/RDP). Event ID 4625 indicates a failed logon. High-priority correlation: multiple 4625 events followed by a 4624 on a privileged service account (e.g., svc_*) within 15 minutes warrants immediate L2 escalation.',
      JSON.stringify(['4624', '4625', 'windows', 'logon-type']), 'Meridian Identity Security Standard', now, now
    ],
    [
      'kb_3', 'org_meridian', 'SIEM Integration Required Permissions (Wazuh, Splunk, Sentinel)', 'siem_guide',
      'Wazuh: Requires read-only API role with agents:read, security:read, and indexer read permissions on wazuh-alerts-*. Splunk: Requires REST API token with search, list_inputs, and indexes_list capabilities plus optional HEC token for event forwarding. Microsoft Sentinel: Requires Entra ID Service Principal with Microsoft Sentinel Reader and Log Analytics Reader roles on the target Workspace.',
      JSON.stringify(['wazuh', 'splunk', 'sentinel', 'permissions', 'siem']), 'Platform Integration Architecture Doc', now, now
    ],
    [
      'kb_4', 'org_meridian', 'Financial Treasury Workstation Containment Policy', 'policy',
      'Automated endpoint isolation on Tier-1 Treasury or SWIFT hosts MUST NOT execute autonomously. Analysts must submit a containment recommendation workflow requiring explicit approval from a SOC Manager or Administrator. All isolation approvals are written to immutable audit logs.',
      JSON.stringify(['containment', 'approval', 'swift', 'treasury', 'governance']), 'Meridian Enterprise Risk Policy v3.2', now, now
    ],
  ];
  for (const doc of kbDocs) {
    insertKB.run(...doc);
  }

  // 15. Seed Initial Report
  db.prepare(
    `INSERT INTO reports (id, org_id, title, report_type, data_source_label, generated_by, summary, payload_json, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    'rep_1', 'org_meridian', 'Daily SOC Operations Summary (Baseline)', 'daily_soc_activity',
    'DEMO DATA (Simulated SIEM Connectors)', 'System Baseline',
    'Summary of simulated security events, triaged alerts, and open investigations prior to live SIEM cutover.',
    JSON.stringify({ totalEvents: 10, criticalAlerts: 2, highAlerts: 2, openIncidents: 2, dataClassification: 'DEMO DATA' }),
    hoursAgo(1)
  );
}
