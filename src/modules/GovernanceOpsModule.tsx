import React, { useCallback, useEffect, useState } from 'react';
import {
  Bot,
  CheckCircle2,
  Download,
  FileText,
  KeyRound,
  PlugZap,
  Printer,
  Search,
  ServerCog,
  UserPlus,
} from 'lucide-react';
import { apiFetch, getAuthToken } from '../lib/api';
import {
  EmptyState,
  LoadingRows,
  Panel,
  SectionHeader,
  SeverityIndicator,
  formatIsoShort,
} from '../components/UiPrimitives';
import type {
  AuditLogRecord,
  AuthUser,
  KnowledgeDoc,
  ReportRecord,
  SecurityEvent,
  SiemIntegration,
  VulnerabilityRecord,
} from '../types/soc';

export function VulnerabilityModule() {
  const [vulns, setVulns] = useState<VulnerabilityRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadVulns = useCallback(async () => {
    setLoading(true);
    try {
      const res = await apiFetch<{ vulnerabilities: VulnerabilityRecord[] }>('/vulnerabilities');
      setVulns(res.vulnerabilities);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load vulnerabilities');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadVulns();
  }, [loadVulns]);

  async function updateStatus(id: string, status: string) {
    setError(null);
    try {
      await apiFetch(`/vulnerabilities/${id}`, {
        method: 'PATCH',
        body: JSON.stringify({ status }),
      });
      await loadVulns();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update status');
    }
  }

  return (
    <div className="space-y-6">
      <SectionHeader
        title="AI Vulnerability Prioritization"
        subtitle="Composite business risk prioritization combining CVSS, EPSS exploit probability, CISA KEV status, asset criticality, and internet exposure."
      />
      {error && (
        <div className="p-3 rounded-lg bg-red-50 dark:bg-red-950/30 border border-red-200 dark:border-red-800 text-xs text-red-700 dark:text-red-300">
          {error}
        </div>
      )}
      <Panel title={`Remediation Queue (${vulns.length})`}>
        {loading ? (
          <LoadingRows count={4} />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                  <th className="py-2 text-left font-medium">CVE / Title</th>
                  <th className="py-2 text-left font-medium">Asset</th>
                  <th className="py-2 text-right font-medium">CVSS</th>
                  <th className="py-2 text-right font-medium">EPSS</th>
                  <th className="py-2 text-left font-medium">KEV / Exposure</th>
                  <th className="py-2 text-right font-medium">Business Risk</th>
                  <th className="py-2 text-right font-medium">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
                {vulns.map((v) => (
                  <tr key={v.id}>
                    <td className="py-3 pr-3">
                      <div className="font-mono font-semibold text-cyan-600 dark:text-cyan-400">{v.cve_id}</div>
                      <div className="font-medium text-slate-900 dark:text-slate-100">{v.title}</div>
                      <div className="text-[11px] text-slate-500 mt-0.5">{v.remediation}</div>
                    </td>
                    <td className="py-3 pr-3 font-mono">
                      <div>{v.asset_hostname}</div>
                      <div className="text-[11px] text-slate-500">Criticality: {v.asset_criticality}</div>
                    </td>
                    <td className="py-3 pr-3 text-right font-mono tabular-nums">{v.cvss_score.toFixed(1)}</td>
                    <td className="py-3 pr-3 text-right font-mono tabular-nums">{(v.epss_score * 100).toFixed(0)}%</td>
                    <td className="py-3 pr-3">
                      {v.cisa_kev ? 'CISA KEV' : 'Non-KEV'} · {v.internet_exposed ? 'Internet-Facing' : 'Internal'}
                    </td>
                    <td className="py-3 pr-3 text-right font-mono tabular-nums font-semibold text-red-600 dark:text-red-400">
                      {v.business_risk_score.toFixed(1)}/100
                    </td>
                    <td className="py-3 text-right">
                      <select
                        value={v.status}
                        onChange={(e) => updateStatus(v.id, e.target.value)}
                        className="px-2 py-1 text-xs rounded border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900"
                      >
                        <option value="open">Open</option>
                        <option value="in_remediation">In Remediation</option>
                        <option value="mitigated">Mitigated</option>
                        <option value="accepted_risk">Accepted Risk</option>
                      </select>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
    </div>
  );
}

export function LogIntelligenceModule() {
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [search, setSearch] = useState('');
  const [sourceType, setSourceType] = useState('');
  const [eventCode, setEventCode] = useState('');
  const [selected, setSelected] = useState<SecurityEvent | null>(null);
  const [aiExplanation, setAiExplanation] = useState<string | null>(null);
  const [explaining, setExplaining] = useState(false);
  const [loading, setLoading] = useState(true);

  const loadLogs = useCallback(async () => {
    setLoading(true);
    try {
      const qs = new URLSearchParams();
      if (search) qs.set('search', search);
      if (sourceType) qs.set('sourceType', sourceType);
      if (eventCode) qs.set('eventCode', eventCode);
      const res = await apiFetch<{ events: SecurityEvent[] }>(`/events?${qs.toString()}`);
      setEvents(res.events);
      if (!selected && res.events.length > 0) setSelected(res.events[0]);
    } finally {
      setLoading(false);
    }
  }, [search, sourceType, eventCode, selected]);

  useEffect(() => {
    loadLogs();
  }, [loadLogs]);

  async function explainEvent(ev: SecurityEvent) {
    setExplaining(true);
    setAiExplanation(null);
    try {
      const res = await apiFetch<{ explanation: string }>(`/events/${ev.id}/explain`, { method: 'POST' });
      setAiExplanation(res.explanation);
    } catch (err) {
      setAiExplanation(`Explanation error: ${err instanceof Error ? err.message : 'Unknown error'}`);
    } finally {
      setExplaining(false);
    }
  }

  return (
    <div className="space-y-6">
      <SectionHeader
        title="Intelligent Log Analysis"
        subtitle="Cross-source log correlation supporting Windows Event Logs (4624/4625), Linux auth, Syslog, Firewall, Wazuh, Splunk, and Sentinel."
      />

      <div className="flex flex-wrap items-center gap-2.5">
        <div className="relative flex-1 min-w-[220px]">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search raw logs, accounts, hosts, or IPs..."
            className="w-full pl-9 pr-3 py-2 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#0D1627]"
          />
        </div>
        <select
          value={sourceType}
          onChange={(e) => setSourceType(e.target.value)}
          className="px-3 py-2 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#0D1627]"
        >
          <option value="">All Log Sources</option>
          <option value="windows_event">Windows Event Logs</option>
          <option value="linux_auth">Linux Auth (sshd/sudo)</option>
          <option value="syslog">Syslog</option>
          <option value="firewall">Firewall</option>
          <option value="suricata">Suricata IDS</option>
          <option value="zeek">Zeek Metadata</option>
          <option value="sentinel">Sentinel Incidents</option>
        </select>
        <button
          onClick={() => setEventCode(eventCode === '4625' ? '' : '4625')}
          className={`px-3 py-2 text-xs font-mono rounded-lg border cursor-pointer ${
            eventCode === '4625' ? 'bg-cyan-600 text-white border-cyan-600' : 'border-slate-200 dark:border-slate-700'
          }`}
        >
          Filter Event 4625 (Failed Logon)
        </button>
        <button
          onClick={() => setEventCode(eventCode === '4624' ? '' : '4624')}
          className={`px-3 py-2 text-xs font-mono rounded-lg border cursor-pointer ${
            eventCode === '4624' ? 'bg-cyan-600 text-white border-cyan-600' : 'border-slate-200 dark:border-slate-700'
          }`}
        >
          Filter Event 4624 (Success Logon)
        </button>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <Panel title={`Normalized Log Timeline (${events.length})`} className="lg:col-span-6">
          {loading ? (
            <LoadingRows count={5} />
          ) : events.length === 0 ? (
            <EmptyState title="No matching logs" description="Clear filters to inspect all normalized logs." />
          ) : (
            <div className="space-y-2 max-h-[520px] overflow-y-auto pr-1">
              {events.map((ev) => (
                <button
                  key={ev.id}
                  onClick={() => {
                    setSelected(ev);
                    setAiExplanation(null);
                  }}
                  className={`w-full text-left p-3 rounded-lg border transition-colors cursor-pointer ${
                    selected?.id === ev.id
                      ? 'border-cyan-500 bg-cyan-50/40 dark:bg-cyan-950/25'
                      : 'border-slate-200 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-slate-800/40'
                  }`}
                >
                  <div className="flex items-center justify-between text-[11px]">
                    <span className="font-mono text-cyan-600 dark:text-cyan-400">
                      {ev.source_siem} · {ev.event_code || ev.source_type}
                    </span>
                    <SeverityIndicator severity={ev.severity} />
                  </div>
                  <div className="text-xs font-medium text-slate-900 dark:text-slate-100 mt-1">{ev.message}</div>
                  <div className="text-[11px] font-mono text-slate-500 mt-1">
                    {ev.host} · {ev.username || 'N/A'} · {formatIsoShort(ev.timestamp)}
                  </div>
                </button>
              ))}
            </div>
          )}
        </Panel>

        <Panel title="Raw Event & AI Forensic Explanation" className="lg:col-span-6">
          {!selected ? (
            <EmptyState title="Select a log entry" description="Inspect raw payload and generate an AI explanation." />
          ) : (
            <div className="space-y-4">
              <div className="p-3 rounded-lg bg-slate-950 text-slate-200 font-mono text-[11px] overflow-x-auto whitespace-pre-wrap break-all">
                {selected.raw_log}
              </div>

              <button
                onClick={() => explainEvent(selected)}
                disabled={explaining}
                className="px-4 py-2 text-xs font-medium rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white inline-flex items-center gap-1.5 cursor-pointer"
              >
                <Bot className="w-3.5 h-3.5" />
                <span>{explaining ? 'Analyzing Log...' : 'Explain Log with AI'}</span>
              </button>

              {aiExplanation && (
                <div className="p-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#091120] text-xs whitespace-pre-wrap leading-relaxed">
                  {aiExplanation}
                </div>
              )}
            </div>
          )}
        </Panel>
      </div>
    </div>
  );
}

export function SiemIntegrationsModule() {
  const [integrations, setIntegrations] = useState<SiemIntegration[]>([]);
  const [docs, setDocs] = useState<Record<string, { officialApi: string; requiredPermissions: string[] }>>({});
  const [editingId, setEditingId] = useState<string | null>(null);
  const [formMode, setFormMode] = useState<'demo' | 'live'>('demo');
  const [formConfig, setFormConfig] = useState<Record<string, string>>({});
  const [formSecret, setFormSecret] = useState('');
  const [testMessage, setTestMessage] = useState<Record<string, string>>({});
  const [loading, setLoading] = useState(true);

  const loadIntegrations = useCallback(async () => {
    setLoading(true);
    try {
      const res = await apiFetch<{
        integrations: SiemIntegration[];
        permissionDocs: Record<string, { officialApi: string; requiredPermissions: string[] }>;
      }>('/integrations');
      setIntegrations(res.integrations);
      setDocs(res.permissionDocs);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadIntegrations();
  }, [loadIntegrations]);

  function startEdit(item: SiemIntegration) {
    setEditingId(item.id);
    setFormMode(item.mode);
    const parsed = JSON.parse(item.config_json || '{}') as Record<string, unknown>;
    const flat: Record<string, string> = {};
    for (const [k, v] of Object.entries(parsed)) {
      if (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') {
        flat[k] = String(v);
      }
    }
    setFormConfig(flat);
    setFormSecret('');
  }

  async function saveEdit(id: string) {
    await apiFetch(`/integrations/${id}`, {
      method: 'PUT',
      body: JSON.stringify({
        mode: formMode,
        config: formConfig,
        secretCredential: formSecret || undefined,
      }),
    });
    setEditingId(null);
    await loadIntegrations();
  }

  async function testConnection(id: string) {
    setTestMessage((prev) => ({ ...prev, [id]: 'Testing connector...' }));
    try {
      const res = await apiFetch<{ result: { statusLabel: string; message: string } }>(`/integrations/${id}/test`, {
        method: 'POST',
      });
      setTestMessage((prev) => ({ ...prev, [id]: `${res.result.statusLabel}: ${res.result.message}` }));
      await loadIntegrations();
    } catch (err) {
      setTestMessage((prev) => ({ ...prev, [id]: err instanceof Error ? err.message : 'Test failed' }));
    }
  }

  return (
    <div className="space-y-6">
      <SectionHeader
        title="SIEM Integration Hub"
        subtitle="Dedicated connectors for Wazuh, Splunk, Microsoft Sentinel, Suricata, and Zeek. Credentials are encrypted with AES-256-GCM on the server."
      />

      {loading ? (
        <LoadingRows count={4} />
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
          {integrations.map((item) => {
            const doc = docs[item.provider];
            const isEditing = editingId === item.id;
            return (
              <Panel
                key={item.id}
                title={item.display_name}
                subtitle={`Provider: ${item.provider.toUpperCase()} · Mode: ${item.mode.toUpperCase()} · Health: ${item.health_status}`}
                headerRight={
                  <div className="flex gap-2">
                    <button
                      onClick={() => testConnection(item.id)}
                      className="px-3 py-1.5 text-xs font-medium rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white inline-flex items-center gap-1 cursor-pointer"
                    >
                      <PlugZap className="w-3.5 h-3.5" />
                      <span>Test</span>
                    </button>
                    <button
                      onClick={() => (isEditing ? setEditingId(null) : startEdit(item))}
                      className="px-3 py-1.5 text-xs rounded-lg border border-slate-200 dark:border-slate-700 cursor-pointer"
                    >
                      {isEditing ? 'Cancel' : 'Configure'}
                    </button>
                  </div>
                }
              >
                <div className="space-y-3 text-xs">
                  <div className="grid grid-cols-3 gap-2 font-mono tabular-nums text-slate-600 dark:text-slate-300">
                    <div>Agents: {item.agent_count}</div>
                    <div>Events: {item.events_ingested}</div>
                    <div>Sync: {item.last_sync_at ? item.last_sync_at.slice(11, 19) + 'Z' : 'Never'}</div>
                  </div>

                  {doc && (
                    <div className="p-2.5 rounded-lg bg-slate-50 dark:bg-[#091120] border border-slate-200 dark:border-slate-800 space-y-1">
                      <div className="text-[11px] font-medium text-slate-700 dark:text-slate-300">{doc.officialApi}</div>
                      <div className="text-[11px] text-slate-500">
                        Required Permissions: {doc.requiredPermissions.join(', ')}
                      </div>
                    </div>
                  )}

                  {testMessage[item.id] && (
                    <div className="p-2.5 rounded-lg border border-cyan-200 dark:border-cyan-800/60 bg-cyan-50/50 dark:bg-cyan-950/25 text-cyan-800 dark:text-cyan-200">
                      {testMessage[item.id]}
                    </div>
                  )}

                  {isEditing && (
                    <div className="pt-3 border-t border-slate-200 dark:border-slate-800 space-y-2.5">
                      <div>
                        <label className="block text-slate-500 mb-1">Integration Mode</label>
                        <select
                          value={formMode}
                          onChange={(e) => setFormMode(e.target.value as 'demo' | 'live')}
                          className="w-full px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900"
                        >
                          <option value="demo">DEMO Mode (Simulated Telemetry)</option>
                          <option value="live">LIVE Mode (Real External Endpoint)</option>
                        </select>
                      </div>
                      {Object.entries(formConfig).map(([key, val]) => (
                        <div key={key}>
                          <label className="block text-slate-500 mb-1">{key}</label>
                          <input
                            value={val}
                            onChange={(e) => setFormConfig({ ...formConfig, [key]: e.target.value })}
                            className="w-full px-3 py-1.5 font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900"
                          />
                        </div>
                      ))}
                      <div>
                        <label className="block text-slate-500 mb-1">API Password / Bearer Token / Client Secret (stored encrypted)</label>
                        <input
                          type="password"
                          value={formSecret}
                          onChange={(e) => setFormSecret(e.target.value)}
                          placeholder="Leave blank to keep existing secret"
                          className="w-full px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900"
                        />
                      </div>
                      <button
                        onClick={() => saveEdit(item.id)}
                        className="w-full py-2 rounded-lg bg-cyan-600 text-white font-medium cursor-pointer"
                      >
                        Save Integration Configuration
                      </button>
                    </div>
                  )}
                </div>
              </Panel>
            );
          })}
        </div>
      )}
    </div>
  );
}

export function ReportsModule() {
  const [reports, setReports] = useState<ReportRecord[]>([]);
  const [reportType, setReportType] = useState('daily_soc_activity');
  const [title, setTitle] = useState('');
  const [loading, setLoading] = useState(true);

  const loadReports = useCallback(async () => {
    setLoading(true);
    try {
      const res = await apiFetch<{ reports: ReportRecord[] }>('/reports');
      setReports(res.reports);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadReports();
  }, [loadReports]);

  async function generateReport(e: React.FormEvent) {
    e.preventDefault();
    await apiFetch('/reports/generate', {
      method: 'POST',
      body: JSON.stringify({ reportType, title }),
    });
    setTitle('');
    await loadReports();
  }

  async function downloadCsv(rep: ReportRecord) {
    const token = getAuthToken();
    const resp = await fetch(`/api/v1/reports/${rep.id}/export`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    const text = await resp.text();
    const blob = new Blob([text], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${rep.id}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <div className="space-y-6">
      <SectionHeader
        title="Security Reporting Center"
        subtitle="Executive and compliance security reports with explicit telemetry source attribution and CSV/PDF export."
        action={
          <button
            onClick={() => window.print()}
            className="px-3.5 py-2 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 inline-flex items-center gap-1.5 cursor-pointer"
          >
            <Printer className="w-3.5 h-3.5" />
            <span>Print / Save PDF</span>
          </button>
        }
      />

      <Panel title="Generate Security Report">
        <form onSubmit={generateReport} className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <select
            value={reportType}
            onChange={(e) => setReportType(e.target.value)}
            className="px-3 py-2 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900"
          >
            <option value="daily_soc_activity">Daily SOC Activity</option>
            <option value="weekly_security_summary">Weekly Security Summary</option>
            <option value="monthly_security_overview">Monthly Security Overview</option>
            <option value="incident_investigation">Incident Investigations</option>
            <option value="vulnerability_assessment">Vulnerability Assessment</option>
            <option value="siem_integration_health">SIEM Integration Health</option>
          </select>
          <input
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            placeholder="Custom report title (optional)"
            className="px-3 py-2 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900"
          />
          <button type="submit" className="px-4 py-2 text-xs font-medium rounded-lg bg-cyan-600 text-white cursor-pointer">
            Generate Report Snapshot
          </button>
        </form>
      </Panel>

      <Panel title={`Generated Reports (${reports.length})`}>
        {loading ? (
          <LoadingRows count={3} />
        ) : (
          <div className="space-y-3">
            {reports.map((rep) => (
              <div key={rep.id} className="p-4 rounded-lg border border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div>
                  <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">{rep.title}</div>
                  <div className="text-xs text-slate-600 dark:text-slate-300 mt-1">{rep.summary}</div>
                  <div className="text-[11px] font-mono text-slate-500 mt-1">
                    Source: {rep.data_source_label} · By {rep.generated_by} · {formatIsoShort(rep.created_at)}
                  </div>
                </div>
                <button
                  onClick={() => downloadCsv(rep)}
                  className="px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 inline-flex items-center gap-1.5 shrink-0 cursor-pointer"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>Export CSV</span>
                </button>
              </div>
            ))}
          </div>
        )}
      </Panel>
    </div>
  );
}

export function KnowledgeBaseModule() {
  const [docs, setDocs] = useState<KnowledgeDoc[]>([]);
  const [title, setTitle] = useState('');
  const [category, setCategory] = useState('playbook');
  const [content, setContent] = useState('');

  const loadDocs = useCallback(async () => {
    const res = await apiFetch<{ documents: KnowledgeDoc[] }>('/knowledge');
    setDocs(res.documents);
  }, []);

  useEffect(() => {
    loadDocs();
  }, [loadDocs]);

  async function addDoc(e: React.FormEvent) {
    e.preventDefault();
    await apiFetch('/knowledge', {
      method: 'POST',
      body: JSON.stringify({ title, category, content }),
    });
    setTitle('');
    setContent('');
    await loadDocs();
  }

  return (
    <div className="space-y-6">
      <SectionHeader
        title="Approved Security Knowledge Base (RAG)"
        subtitle="Curated SOC playbooks, MITRE ATT&CK references, and response policies used to ground AI SOC Copilot responses."
      />

      <Panel title="Publish Approved Knowledge Document">
        <form onSubmit={addDoc} className="space-y-3">
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            <input
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="Document title"
              required
              className="md:col-span-2 px-3 py-2 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900"
            />
            <select
              value={category}
              onChange={(e) => setCategory(e.target.value)}
              className="px-3 py-2 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900"
            >
              <option value="playbook">SOC Playbook</option>
              <option value="mitre_attck">MITRE ATT&amp;CK</option>
              <option value="siem_guide">SIEM Guide</option>
              <option value="policy">Governance Policy</option>
            </select>
          </div>
          <textarea
            rows={3}
            value={content}
            onChange={(e) => setContent(e.target.value)}
            placeholder="Verified investigation steps or policy guidance..."
            required
            className="w-full px-3 py-2 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900"
          />
          <button type="submit" className="px-4 py-2 text-xs font-medium rounded-lg bg-cyan-600 text-white cursor-pointer">
            Add to Approved RAG Store
          </button>
        </form>
      </Panel>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {docs.map((d) => (
          <Panel key={d.id} title={d.title} subtitle={`${d.category} · Source: ${d.source}`}>
            <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">{d.content}</p>
          </Panel>
        ))}
      </div>
    </div>
  );
}

export function UserManagementModule({ currentUser }: { currentUser: AuthUser }) {
  const [users, setUsers] = useState<Array<{ id: string; email: string; full_name: string; role_id: string; role_name: string; mfa_enabled: number; status: string }>>([]);
  const [roles, setRoles] = useState<Array<{ id: string; name: string; description: string; permissions_json: string }>>([]);
  const [email, setEmail] = useState('');
  const [fullName, setFullName] = useState('');
  const [roleId, setRoleId] = useState('role_l1');
  const [password, setPassword] = useState('');
  const [error, setError] = useState<string | null>(null);

  const loadUsers = useCallback(async () => {
    try {
      const res = await apiFetch<{ users: typeof users; roles: typeof roles }>('/users');
      setUsers(res.users);
      setRoles(res.roles);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load users');
    }
  }, []);

  useEffect(() => {
    loadUsers();
  }, [loadUsers]);

  async function createUser(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      await apiFetch('/users', {
        method: 'POST',
        body: JSON.stringify({ email, fullName, roleId, password, mfaEnabled: true }),
      });
      setEmail('');
      setFullName('');
      setPassword('');
      await loadUsers();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'User creation failed');
    }
  }

  async function toggleStatus(id: string, current: string) {
    await apiFetch(`/users/${id}`, {
      method: 'PATCH',
      body: JSON.stringify({ status: current === 'active' ? 'suspended' : 'active' }),
    });
    await loadUsers();
  }

  const canWrite = currentUser.permissions.includes('users:write');

  return (
    <div className="space-y-6">
      <SectionHeader
        title="User Management & RBAC"
        subtitle="Backend-enforced role-based access control across 6 enterprise security roles."
      />
      {error && (
        <div className="p-3 rounded-lg bg-red-50 dark:bg-red-950/30 border border-red-200 dark:border-red-800 text-xs text-red-700 dark:text-red-300">
          {error}
        </div>
      )}

      {canWrite && (
        <Panel title="Provision SOC User Account">
          <form onSubmit={createUser} className="grid grid-cols-1 md:grid-cols-5 gap-3">
            <input
              type="text"
              value={fullName}
              onChange={(e) => setFullName(e.target.value)}
              placeholder="Full name"
              required
              className="px-3 py-2 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900"
            />
            <input
              type="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="analyst@org.local"
              required
              className="px-3 py-2 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900"
            />
            <select
              value={roleId}
              onChange={(e) => setRoleId(e.target.value)}
              className="px-3 py-2 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900"
            >
              {roles.map((r) => (
                <option key={r.id} value={r.id}>
                  {r.name}
                </option>
              ))}
            </select>
            <input
              type="password"
              minLength={10}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Password (min 10 chars)"
              required
              className="px-3 py-2 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900"
            />
            <button type="submit" className="px-4 py-2 text-xs font-medium rounded-lg bg-cyan-600 text-white inline-flex items-center justify-center gap-1.5 cursor-pointer">
              <UserPlus className="w-3.5 h-3.5" />
              <span>Create User</span>
            </button>
          </form>
        </Panel>
      )}

      <Panel title={`Organization Users (${users.length})`}>
        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                <th className="py-2 text-left font-medium">Name / Email</th>
                <th className="py-2 text-left font-medium">Role</th>
                <th className="py-2 text-left font-medium">MFA</th>
                <th className="py-2 text-left font-medium">Status</th>
                {canWrite && <th className="py-2 text-right font-medium">Action</th>}
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
              {users.map((u) => (
                <tr key={u.id}>
                  <td className="py-2.5 pr-3">
                    <div className="font-medium text-slate-900 dark:text-slate-100">{u.full_name}</div>
                    <div className="font-mono text-[11px] text-slate-500">{u.email}</div>
                  </td>
                  <td className="py-2.5 pr-3">{u.role_name}</td>
                  <td className="py-2.5 pr-3 font-mono">{u.mfa_enabled ? 'MFA Ready' : 'Disabled'}</td>
                  <td className="py-2.5 pr-3 font-mono">{u.status}</td>
                  {canWrite && (
                    <td className="py-2.5 text-right">
                      <button
                        onClick={() => toggleStatus(u.id, u.status)}
                        className="px-2.5 py-1 text-[11px] rounded border border-slate-200 dark:border-slate-700 cursor-pointer"
                      >
                        {u.status === 'active' ? 'Suspend' : 'Activate'}
                      </button>
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>
    </div>
  );
}

export function AuditLogsModule() {
  const [logs, setLogs] = useState<AuditLogRecord[]>([]);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    apiFetch<{ logs: AuditLogRecord[] }>('/audit-logs')
      .then((res) => setLogs(res.logs))
      .catch((err) => setError(err instanceof Error ? err.message : 'Access denied'));
  }, []);

  return (
    <div className="space-y-6">
      <SectionHeader
        title="Security Audit Logs"
        subtitle="Immutable record of authentication events, RBAC denials, SIEM edits, workflow approvals, and report exports."
      />
      {error && (
        <div className="p-3 rounded-lg bg-red-50 dark:bg-red-950/30 border border-red-200 dark:border-red-800 text-xs text-red-700 dark:text-red-300">
          {error}
        </div>
      )}
      <Panel title={`Recorded Audit Events (${logs.length})`}>
        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                <th className="py-2 text-left font-medium">Timestamp</th>
                <th className="py-2 text-left font-medium">Actor</th>
                <th className="py-2 text-left font-medium">Action</th>
                <th className="py-2 text-left font-medium">Resource</th>
                <th className="py-2 text-right font-medium">Outcome</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
              {logs.map((l) => (
                <tr key={l.id}>
                  <td className="py-2 pr-3 font-mono text-slate-500 whitespace-nowrap">{formatIsoShort(l.created_at)}</td>
                  <td className="py-2 pr-3 font-mono">{l.user_email}</td>
                  <td className="py-2 pr-3 font-mono text-cyan-600 dark:text-cyan-400">{l.action}</td>
                  <td className="py-2 pr-3 font-mono">
                    {l.resource_type} {l.resource_id ? `(${l.resource_id})` : ''}
                  </td>
                  <td
                    className={`py-2 text-right font-mono uppercase ${
                      l.outcome === 'success' ? 'text-emerald-600 dark:text-emerald-400' : 'text-red-600 dark:text-red-400'
                    }`}
                  >
                    {l.outcome}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>
    </div>
  );
}

export function SystemSettingsModule({ currentUser }: { currentUser: AuthUser }) {
  const [llmProvider, setLlmProvider] = useState<'gemini' | 'local_llm'>('gemini');
  const [localLlmUrl, setLocalLlmUrl] = useState('');
  const [localLlmModel, setLocalLlmModel] = useState('llama3.1:8b-instruct');
  const [retentionDays, setRetentionDays] = useState(180);
  const [deploymentMode, setDeploymentMode] = useState<'on_premises' | 'hybrid'>('on_premises');
  const [geminiConfigured, setGeminiConfigured] = useState(false);
  const [savedMsg, setSavedMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    apiFetch<{
      settings: {
        llm_provider: 'gemini' | 'local_llm';
        local_llm_url: string;
        local_llm_model: string;
        retention_days: number;
        deployment_mode: 'on_premises' | 'hybrid';
      };
      geminiConfigured: boolean;
    }>('/settings').then((res) => {
      if (res.settings) {
        setLlmProvider(res.settings.llm_provider);
        setLocalLlmUrl(res.settings.local_llm_url);
        setLocalLlmModel(res.settings.local_llm_model);
        setRetentionDays(res.settings.retention_days);
        setDeploymentMode(res.settings.deployment_mode);
      }
      setGeminiConfigured(res.geminiConfigured);
    });
  }, []);

  async function saveSettings(e: React.FormEvent) {
    e.preventDefault();
    setSavedMsg(null);
    setError(null);
    try {
      await apiFetch('/settings', {
        method: 'PUT',
        body: JSON.stringify({ llmProvider, localLlmUrl, localLlmModel, retentionDays, deploymentMode }),
      });
      setSavedMsg('System settings updated and audited.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Save failed');
    }
  }

  const canWrite = currentUser.permissions.includes('settings:write');

  return (
    <div className="space-y-6">
      <SectionHeader
        title="System Settings & On-Premises Deployment"
        subtitle="Configure AI LLM providers (Cloud Gemini vs Air-Gapped Local LLM), retention policies, and deployment posture."
      />

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <Panel title="AI Provider & Platform Configuration" className="lg:col-span-7">
          <form onSubmit={saveSettings} className="space-y-4 text-xs">
            <div className="p-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#091120] flex items-center justify-between">
              <span className="inline-flex items-center gap-2 font-medium">
                <KeyRound className="w-4 h-4 text-cyan-500" />
                Server Gemini API Environment Key
              </span>
              <span className={geminiConfigured ? 'text-emerald-600 dark:text-emerald-400 font-mono' : 'text-amber-600 dark:text-amber-400 font-mono'}>
                {geminiConfigured ? 'CONFIGURED' : 'NOT SET IN SECRETS'}
              </span>
            </div>

            <div>
              <label className="block font-medium mb-1">Active LLM Provider</label>
              <select
                disabled={!canWrite}
                value={llmProvider}
                onChange={(e) => setLlmProvider(e.target.value as 'gemini' | 'local_llm')}
                className="w-full px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900"
              >
                <option value="gemini">Server-Side Gemini API (gemini-4-hydrogen)</option>
                <option value="local_llm">On-Premises Local LLM (Ollama / vLLM OpenAI-compatible)</option>
              </select>
            </div>

            {llmProvider === 'local_llm' && (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                <div>
                  <label className="block font-medium mb-1">Local LLM Endpoint URL</label>
                  <input
                    disabled={!canWrite}
                    value={localLlmUrl}
                    onChange={(e) => setLocalLlmUrl(e.target.value)}
                    placeholder="https://llm.corp.example/v1/chat/completions"
                    className="w-full px-3 py-2 font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900"
                  />
                </div>
                <div>
                  <label className="block font-medium mb-1">Local Model Name</label>
                  <input
                    disabled={!canWrite}
                    value={localLlmModel}
                    onChange={(e) => setLocalLlmModel(e.target.value)}
                    className="w-full px-3 py-2 font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900"
                  />
                </div>
              </div>
            )}

            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              <div>
                <label className="block font-medium mb-1">Deployment Architecture</label>
                <select
                  disabled={!canWrite}
                  value={deploymentMode}
                  onChange={(e) => setDeploymentMode(e.target.value as 'on_premises' | 'hybrid')}
                  className="w-full px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900"
                >
                  <option value="on_premises">On-Premises Primary</option>
                  <option value="hybrid">Hybrid Enterprise Bridge</option>
                </select>
              </div>
              <div>
                <label className="block font-medium mb-1">Telemetry Retention (Days)</label>
                <input
                  disabled={!canWrite}
                  type="number"
                  min={7}
                  max={3650}
                  value={retentionDays}
                  onChange={(e) => setRetentionDays(Number(e.target.value))}
                  className="w-full px-3 py-2 font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900"
                />
              </div>
            </div>

            {savedMsg && (
              <div className="text-emerald-600 dark:text-emerald-400 flex items-center gap-1.5">
                <CheckCircle2 className="w-4 h-4" />
                <span>{savedMsg}</span>
              </div>
            )}
            {error && <div className="text-red-600 dark:text-red-400">{error}</div>}

            {canWrite && (
              <button type="submit" className="px-4 py-2 rounded-lg bg-cyan-600 text-white font-medium cursor-pointer">
                Save Configuration
              </button>
            )}
          </form>
        </Panel>

        <Panel title="On-Premises Deployment Artifacts" subtitle="Included Docker & PostgreSQL infrastructure" className="lg:col-span-5">
          <div className="space-y-2.5 text-xs text-slate-600 dark:text-slate-300">
            <div className="flex items-start gap-2">
              <ServerCog className="w-4 h-4 text-cyan-500 shrink-0 mt-0.5" />
              <span>
                <span className="font-mono font-medium text-slate-900 dark:text-slate-100">deploy/docker-compose.yml</span> — Multi-container stack with App, PostgreSQL 16, Redis, and Nginx TLS reverse proxy.
              </span>
            </div>
            <div className="flex items-start gap-2">
              <FileText className="w-4 h-4 text-cyan-500 shrink-0 mt-0.5" />
              <span>
                <span className="font-mono font-medium text-slate-900 dark:text-slate-100">deploy/postgres/001_initial_schema.sql</span> — Production PostgreSQL schema with indexes and foreign keys.
              </span>
            </div>
            <div className="flex items-start gap-2">
              <Bot className="w-4 h-4 text-cyan-500 shrink-0 mt-0.5" />
              <span>
                <span className="font-mono font-medium text-slate-900 dark:text-slate-100">docs/ON_PREM_DEPLOYMENT.md</span> — Air-gapped installation, backup, and SIEM RBAC documentation.
              </span>
            </div>
          </div>
        </Panel>
      </div>
    </div>
  );
}
