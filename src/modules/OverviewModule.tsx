import React, { useCallback, useEffect, useState } from 'react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import {
  Activity,
  AlertOctagon,
  Bot,
  Database,
  Plus,
  RefreshCw,
  Server,
  ShieldCheck,
  Wifi,
} from 'lucide-react';
import { apiFetch } from '../lib/api';
import {
  DataClassificationBanner,
  EmptyState,
  LoadingRows,
  Panel,
  SectionHeader,
  SeverityIndicator,
  formatIsoShort,
} from '../components/UiPrimitives';
import type { AlertRecord, IncidentRecord, NavModuleId, SecurityEvent, SiemIntegration } from '../types/soc';

interface DashboardPayload {
  dataClassification: string;
  kpis: {
    totalSecurityEvents: number;
    criticalAlerts: number;
    highPriorityIncidents: number;
    mediumPriorityIncidents: number;
    lowPriorityAlerts: number;
    activeEndpoints: number;
    connectedSiems: number;
    configuredIntegrations: number;
    resolvedIncidents: number;
    totalIncidents: number;
  };
  charts: {
    eventsOverTime: Array<{ time: string; events: number; alerts: number; blocked: number }>;
    severityDistribution: Array<{ name: string; value: number }>;
    siemSourceDistribution: Array<{ name: string; value: number }>;
    incidentCategories: Array<{ name: string; value: number }>;
  };
  topSourceIps: Array<{ ip: string; hits: number; maxSeverity: string }>;
  topEndpoints: Array<{ id: string; hostname: string; ip_address: string; criticality: string; risk_score: number; status: string }>;
  recentAlerts: AlertRecord[];
  recentIncidents: IncidentRecord[];
  integrations: SiemIntegration[];
  systemHealth: {
    apiStatus: string;
    databaseStatus: string;
    websocketStatus: string;
    aiProviderStatus: string;
    deploymentMode: string;
  };
}

const SEVERITY_COLORS: Record<string, string> = {
  critical: '#EF4444',
  high: '#F97316',
  medium: '#F59E0B',
  low: '#10B981',
};

export function OverviewDashboard({
  onNavigate,
  wsSignal,
}: {
  onNavigate: (tab: NavModuleId) => void;
  wsSignal: number;
}) {
  const [data, setData] = useState<DashboardPayload | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [aiSummary, setAiSummary] = useState<string | null>(null);
  const [summarizing, setSummarizing] = useState(false);

  const loadDashboard = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiFetch<DashboardPayload>('/dashboard');
      setData(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load dashboard telemetry');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadDashboard();
  }, [loadDashboard, wsSignal]);

  async function generateExecutiveSummary() {
    setSummarizing(true);
    try {
      const res = await apiFetch<{ answer: string }>('/ai/copilot', {
        method: 'POST',
        body: JSON.stringify({
          question:
            'Provide a concise 4-bullet executive security posture summary of the current alerts, highest risk endpoint, and pending containment priorities. Explicitly label DEMO DATA if applicable.',
        }),
      });
      setAiSummary(res.answer);
    } catch (err) {
      setAiSummary(`AI Summary unavailable: ${err instanceof Error ? err.message : 'Unknown error'}`);
    } finally {
      setSummarizing(false);
    }
  }

  return (
    <div className="space-y-6">
      <SectionHeader
        title="Security Operations Overview"
        subtitle="Centralized threat posture, SIEM correlation telemetry, and active incident tracking."
        action={
          <>
            <button
              onClick={generateExecutiveSummary}
              disabled={summarizing}
              className="px-3.5 py-2 text-xs font-medium rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white transition-colors inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-60 whitespace-nowrap"
            >
              <Bot className="w-3.5 h-3.5" />
              <span>{summarizing ? 'Generating AI Brief...' : 'AI Posture Brief'}</span>
            </button>
            <button
              onClick={loadDashboard}
              className="px-3 py-2 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 text-slate-700 dark:text-slate-200 transition-colors inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              <span>Refresh</span>
            </button>
          </>
        }
      />

      {data && <DataClassificationBanner label={data.dataClassification} />}

      {error && (
        <div className="p-4 rounded-xl border border-red-200 dark:border-red-800/70 bg-red-50 dark:bg-red-950/30 text-sm text-red-700 dark:text-red-300">
          {error}
        </div>
      )}

      {aiSummary && (
        <Panel
          title="AI Security Operations Summary"
          subtitle="Evidence-grounded posture synthesis (verify linked telemetry before action)"
          headerRight={
            <button
              onClick={() => setAiSummary(null)}
              className="text-xs text-slate-500 hover:text-slate-700 dark:hover:text-slate-300 cursor-pointer"
            >
              Dismiss
            </button>
          }
        >
          <div className="text-sm text-slate-700 dark:text-slate-200 whitespace-pre-wrap leading-relaxed">{aiSummary}</div>
        </Panel>
      )}

      {loading && !data ? (
        <LoadingRows count={6} />
      ) : data ? (
        <>
          {/* KPI Strip */}
          <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
            {[
              { label: 'Total Security Events', value: data.kpis.totalSecurityEvents, sub: 'Normalized records' },
              { label: 'Critical Alerts', value: data.kpis.criticalAlerts, sub: 'Open P1 severity', accent: 'text-red-600 dark:text-red-400' },
              { label: 'High-Priority Incidents', value: data.kpis.highPriorityIncidents, sub: 'Active investigation', accent: 'text-orange-600 dark:text-orange-400' },
              { label: 'Medium-Priority Incidents', value: data.kpis.mediumPriorityIncidents, sub: 'Open queue' },
              { label: 'Low-Priority Alerts', value: data.kpis.lowPriorityAlerts, sub: 'Informational / FW drops' },
              { label: 'Active Endpoints', value: data.kpis.activeEndpoints, sub: 'Monitored assets' },
              { label: 'Live SIEM Platforms', value: `${data.kpis.connectedSiems}/${data.kpis.configuredIntegrations}`, sub: 'DEMO fallback active' },
              {
                label: 'Incident Resolution',
                value: `${data.kpis.resolvedIncidents}/${data.kpis.totalIncidents}`,
                sub: 'Resolved vs total',
                accent: 'text-emerald-600 dark:text-emerald-400',
              },
            ].map((kpi) => (
              <div
                key={kpi.label}
                className="bg-white dark:bg-[#0D1627] border border-slate-200 dark:border-slate-800/90 rounded-xl p-4"
              >
                <div className="text-xs text-slate-500 dark:text-slate-400">{kpi.label}</div>
                <div className={`text-2xl font-display font-semibold tabular-nums mt-1.5 ${kpi.accent || 'text-slate-900 dark:text-slate-50'}`}>
                  {kpi.value}
                </div>
                <div className="text-xs text-slate-500 dark:text-slate-400 mt-1">{kpi.sub}</div>
              </div>
            ))}
          </div>

          {/* Primary Charts Grid */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
            <Panel
              title="Security Events & Alert Velocity (24h)"
              subtitle="Normalized event volume vs triggered alerts (DEMO baseline)"
              className="lg:col-span-2"
            >
              <div className="h-64">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={data.charts.eventsOverTime}>
                    <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.15)" />
                    <XAxis dataKey="time" stroke="#64748B" fontSize={12} />
                    <YAxis stroke="#64748B" fontSize={12} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#0D1627',
                        borderColor: '#1E293B',
                        color: '#F1F5F9',
                        fontSize: '12px',
                      }}
                    />
                    <Area type="monotone" dataKey="events" name="Security Events" stroke="#06B6D4" fill="#06B6D4" fillOpacity={0.18} />
                    <Area type="monotone" dataKey="blocked" name="Blocked Flows" stroke="#10B981" fill="#10B981" fillOpacity={0.12} />
                    <Area type="monotone" dataKey="alerts" name="Alerts" stroke="#EF4444" fill="#EF4444" fillOpacity={0.18} />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </Panel>

            <Panel title="Threat Severity Distribution" subtitle="Active alert counts by severity">
              <div className="h-64">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={data.charts.severityDistribution}>
                    <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.15)" />
                    <XAxis dataKey="name" stroke="#64748B" fontSize={12} />
                    <YAxis stroke="#64748B" fontSize={12} allowDecimals={false} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#0D1627',
                        borderColor: '#1E293B',
                        color: '#F1F5F9',
                        fontSize: '12px',
                      }}
                    />
                    <Bar dataKey="value" name="Alerts" radius={[4, 4, 0, 0]}>
                      {data.charts.severityDistribution.map((entry) => (
                        <Cell key={entry.name} fill={SEVERITY_COLORS[entry.name] || '#06B6D4'} />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </Panel>
          </div>

          {/* Secondary Charts + Top IPs & Endpoints */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
            <Panel title="SIEM & Sensor Source Distribution" subtitle="Normalized ingestion breakdown">
              <div className="h-52">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={data.charts.siemSourceDistribution} layout="vertical">
                    <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.15)" />
                    <XAxis type="number" stroke="#64748B" fontSize={12} allowDecimals={false} />
                    <YAxis type="category" dataKey="name" stroke="#64748B" fontSize={12} width={75} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#0D1627',
                        borderColor: '#1E293B',
                        color: '#F1F5F9',
                        fontSize: '12px',
                      }}
                    />
                    <Bar dataKey="value" name="Events" fill="#06B6D4" radius={[0, 4, 4, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </Panel>

            <Panel title="Top Suspicious Source IPs" subtitle="Highest event frequency">
              <div className="overflow-x-auto">
                <table className="w-full text-xs">
                  <thead>
                    <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                      <th className="py-2 text-left font-medium">Source IP</th>
                      <th className="py-2 text-left font-medium">Max Severity</th>
                      <th className="py-2 text-right font-medium">Events</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
                    {data.topSourceIps.map((row) => (
                      <tr key={row.ip}>
                        <td className="py-2.5 font-mono tabular-nums text-slate-800 dark:text-slate-200">{row.ip}</td>
                        <td className="py-2.5">
                          <SeverityIndicator severity={row.maxSeverity} />
                        </td>
                        <td className="py-2.5 text-right font-mono tabular-nums text-slate-700 dark:text-slate-300">
                          {row.hits}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </Panel>

            <Panel title="Highest Risk Endpoints" subtitle="Composite endpoint risk scoring">
              <div className="space-y-2.5">
                {data.topEndpoints.map((ep) => (
                  <div key={ep.id} className="flex items-center justify-between gap-3 py-1.5 border-b last:border-b-0 border-slate-100 dark:border-slate-800/70">
                    <div className="min-w-0">
                      <div className="text-xs font-medium text-slate-900 dark:text-slate-100 truncate">{ep.hostname}</div>
                      <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                        {ep.ip_address} · {ep.criticality}
                      </div>
                    </div>
                    <div className="text-right shrink-0">
                      <span
                        className={`text-sm font-mono font-semibold tabular-nums ${
                          ep.risk_score >= 80
                            ? 'text-red-600 dark:text-red-400'
                            : ep.risk_score >= 60
                              ? 'text-orange-600 dark:text-orange-400'
                              : 'text-emerald-600 dark:text-emerald-400'
                        }`}
                      >
                        {ep.risk_score}/100
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            </Panel>
          </div>

          {/* Tables Row */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
            <Panel
              title="Recent Security Alerts"
              subtitle="Prioritized detections requiring triage"
              headerRight={
                <button
                  onClick={() => onNavigate('alerts')}
                  className="text-xs font-medium text-cyan-600 dark:text-cyan-400 hover:underline cursor-pointer"
                >
                  Open Alert Queue
                </button>
              }
            >
              <div className="overflow-x-auto">
                <table className="w-full text-xs">
                  <thead>
                    <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                      <th className="py-2 text-left font-medium">Alert</th>
                      <th className="py-2 text-left font-medium">Source</th>
                      <th className="py-2 text-left font-medium">Severity</th>
                      <th className="py-2 text-right font-medium">Status</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
                    {data.recentAlerts.map((al) => (
                      <tr key={al.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                        <td className="py-2.5 pr-3">
                          <div className="font-medium text-slate-900 dark:text-slate-100">{al.title}</div>
                          <div className="text-[11px] text-slate-500 dark:text-slate-400 font-mono">
                            {al.affected_host} · {al.mitre_technique || 'Unmapped'}
                          </div>
                        </td>
                        <td className="py-2.5 text-slate-600 dark:text-slate-300">{al.source_siem}</td>
                        <td className="py-2.5">
                          <SeverityIndicator severity={al.severity} />
                        </td>
                        <td className="py-2.5 text-right text-slate-700 dark:text-slate-300 capitalize">{al.status.replace('_', ' ')}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </Panel>

            <Panel
              title="Recent Incidents & Integration Health"
              subtitle="Active case lifecycle and SIEM connector status"
              headerRight={
                <button
                  onClick={() => onNavigate('incidents')}
                  className="text-xs font-medium text-cyan-600 dark:text-cyan-400 hover:underline cursor-pointer"
                >
                  Open Incidents
                </button>
              }
            >
              <div className="space-y-3 mb-5">
                {data.recentIncidents.map((inc) => (
                  <div key={inc.id} className="p-3 rounded-lg border border-slate-200 dark:border-slate-800 flex items-start justify-between gap-3">
                    <div className="min-w-0">
                      <div className="text-xs font-mono text-cyan-600 dark:text-cyan-400">
                        {inc.incident_number} · {inc.status}
                      </div>
                      <div className="text-sm font-medium text-slate-900 dark:text-slate-100 mt-0.5 truncate">{inc.title}</div>
                      <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                        Lead: {inc.lead_analyst || 'Unassigned'} · Created {formatIsoShort(inc.created_at)}
                      </div>
                    </div>
                    <SeverityIndicator severity={inc.severity} />
                  </div>
                ))}
              </div>

              <div className="pt-4 border-t border-slate-200 dark:border-slate-800">
                <div className="flex items-center justify-between mb-2.5">
                  <span className="text-xs font-semibold text-slate-800 dark:text-slate-200">Platform &amp; SIEM Health</span>
                  <button
                    onClick={() => onNavigate('integrations')}
                    className="text-xs text-cyan-600 dark:text-cyan-400 hover:underline cursor-pointer"
                  >
                    Configure Connectors
                  </button>
                </div>
                <div className="grid grid-cols-2 gap-2 text-xs">
                  <div className="flex items-center gap-2 text-slate-600 dark:text-slate-300">
                    <Server className="w-3.5 h-3.5 text-emerald-500" />
                    <span>API: {data.systemHealth.apiStatus}</span>
                  </div>
                  <div className="flex items-center gap-2 text-slate-600 dark:text-slate-300">
                    <Database className="w-3.5 h-3.5 text-emerald-500" />
                    <span>DB: {data.systemHealth.databaseStatus}</span>
                  </div>
                  <div className="flex items-center gap-2 text-slate-600 dark:text-slate-300">
                    <Wifi className="w-3.5 h-3.5 text-cyan-500" />
                    <span>WebSocket: {data.systemHealth.websocketStatus}</span>
                  </div>
                  <div className="flex items-center gap-2 text-slate-600 dark:text-slate-300">
                    <ShieldCheck className="w-3.5 h-3.5 text-cyan-500" />
                    <span>Deploy: {data.systemHealth.deploymentMode}</span>
                  </div>
                </div>
              </div>
            </Panel>
          </div>
        </>
      ) : null}
    </div>
  );
}

export function SecurityMonitoringModule({ wsSignal }: { wsSignal: number }) {
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [loading, setLoading] = useState(true);
  const [host, setHost] = useState('FIN-DC-01.meridian.local');
  const [sourceIp, setSourceIp] = useState('203.0.113.77');
  const [eventCode, setEventCode] = useState('4625');
  const [severity, setSeverity] = useState<'critical' | 'high' | 'medium' | 'low'>('high');
  const [message, setMessage] = useState('Simulated failed SMB authentication burst detected on domain controller');
  const [submitting, setSubmitting] = useState(false);
  const [feedback, setFeedback] = useState<string | null>(null);

  const loadEvents = useCallback(async () => {
    setLoading(true);
    try {
      const res = await apiFetch<{ events: SecurityEvent[] }>('/events?limit=25');
      setEvents(res.events);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadEvents();
  }, [loadEvents, wsSignal]);

  async function handleIngest(e: React.FormEvent) {
    e.preventDefault();
    setSubmitting(true);
    setFeedback(null);
    try {
      await apiFetch('/events/ingest', {
        method: 'POST',
        body: JSON.stringify({
          sourceSiem: 'On-Prem Collector',
          sourceType: 'windows_event',
          eventCode,
          severity,
          category: 'Live Collector Ingest',
          host,
          sourceIp,
          message,
          rawLog: `${new Date().toISOString()} WinEventLog:Security EventCode=${eventCode} Host=${host} SrcIP=${sourceIp} Msg="${message}"`,
        }),
      });
      setFeedback('Normalized event ingested and broadcast via WebSocket stream.');
      await loadEvents();
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : 'Failed to ingest event');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="space-y-6">
      <SectionHeader
        title="Real-Time Security Monitoring"
        subtitle="Live normalized event stream via WebSocket transport and collector ingestion testing."
      />

      <Panel
        title="Ingest Normalized Security Event"
        subtitle="Test real-time collector ingestion pipeline and live WebSocket broadcast"
      >
        <form onSubmit={handleIngest} className="grid grid-cols-1 md:grid-cols-5 gap-3">
          <input
            value={host}
            onChange={(e) => setHost(e.target.value)}
            placeholder="Target host"
            required
            className="px-3 py-2 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900"
          />
          <input
            value={sourceIp}
            onChange={(e) => setSourceIp(e.target.value)}
            placeholder="Source IP"
            className="px-3 py-2 text-xs font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900"
          />
          <input
            value={eventCode}
            onChange={(e) => setEventCode(e.target.value)}
            placeholder="Event ID (e.g. 4625)"
            className="px-3 py-2 text-xs font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900"
          />
          <select
            value={severity}
            onChange={(e) => setSeverity(e.target.value as 'critical' | 'high' | 'medium' | 'low')}
            className="px-3 py-2 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900"
          >
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
          <button
            type="submit"
            disabled={submitting}
            className="px-4 py-2 text-xs font-medium rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white inline-flex items-center justify-center gap-1.5 cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>{submitting ? 'Ingesting...' : 'Ingest Event'}</span>
          </button>
          <input
            value={message}
            onChange={(e) => setMessage(e.target.value)}
            placeholder="Event summary message"
            required
            className="md:col-span-5 px-3 py-2 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900"
          />
        </form>
        {feedback && <p className="text-xs text-cyan-600 dark:text-cyan-400 mt-2">{feedback}</p>}
      </Panel>

      <Panel
        title="Live Telemetry Stream"
        subtitle="Chronological normalized events across Wazuh, Splunk, Sentinel, Suricata, and Zeek"
        headerRight={
          <span className="inline-flex items-center gap-1.5 text-xs text-emerald-600 dark:text-emerald-400">
            <Activity className="w-3.5 h-3.5" />
            <span>WebSocket Stream Active</span>
          </span>
        }
      >
        {loading ? (
          <LoadingRows count={5} />
        ) : events.length === 0 ? (
          <EmptyState title="No telemetry events recorded" description="Ingest an event or connect a SIEM integration." />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                  <th className="py-2 text-left font-medium">Timestamp</th>
                  <th className="py-2 text-left font-medium">Source</th>
                  <th className="py-2 text-left font-medium">Severity</th>
                  <th className="py-2 text-left font-medium">Host / IP</th>
                  <th className="py-2 text-left font-medium">Code</th>
                  <th className="py-2 text-left font-medium">Message</th>
                  <th className="py-2 text-right font-medium">Origin</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
                {events.map((ev) => (
                  <tr key={ev.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                    <td className="py-2.5 pr-3 font-mono tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
                      {formatIsoShort(ev.timestamp)}
                    </td>
                    <td className="py-2.5 pr-3 text-slate-700 dark:text-slate-300">{ev.source_siem}</td>
                    <td className="py-2.5 pr-3">
                      <SeverityIndicator severity={ev.severity} />
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-slate-800 dark:text-slate-200">
                      <div>{ev.host}</div>
                      {ev.source_ip && <div className="text-[11px] text-slate-500">{ev.source_ip}</div>}
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-cyan-600 dark:text-cyan-400">{ev.event_code || '-'}</td>
                    <td className="py-2.5 pr-3 text-slate-700 dark:text-slate-200 max-w-md">{ev.message}</td>
                    <td className="py-2.5 text-right font-mono text-[11px] text-slate-500">
                      {ev.is_demo ? 'DEMO' : 'INGESTED'}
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
