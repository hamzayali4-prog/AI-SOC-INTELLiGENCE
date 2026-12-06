import React, { useCallback, useEffect, useState } from 'react';
import {
  Bot,
  CheckCircle,
  FilePlus2,
  FolderPlus,
  Search,
  ShieldAlert,
  XCircle,
} from 'lucide-react';
import { apiFetch } from '../lib/api';
import {
  EmptyState,
  LoadingRows,
  Panel,
  SectionHeader,
  SeverityIndicator,
  formatIsoShort,
} from '../components/UiPrimitives';
import type {
  AiAssessment,
  AlertRecord,
  AuthUser,
  EvidenceRecord,
  IncidentRecord,
  IncidentTimelineItem,
  ResponseWorkflow,
} from '../types/soc';

export function LiveAlertsModule({ user, wsSignal }: { user: AuthUser; wsSignal: number }) {
  const [alerts, setAlerts] = useState<AlertRecord[]>([]);
  const [workflows, setWorkflows] = useState<ResponseWorkflow[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [severityFilter, setSeverityFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [search, setSearch] = useState('');
  const [loading, setLoading] = useState(true);
  const [triageLoading, setTriageLoading] = useState(false);
  const [actionMessage, setActionMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadData = useCallback(async () => {
    setLoading(true);
    try {
      const qs = new URLSearchParams();
      if (severityFilter) qs.set('severity', severityFilter);
      if (statusFilter) qs.set('status', statusFilter);
      if (search) qs.set('search', search);
      const [alRes, wfRes] = await Promise.all([
        apiFetch<{ alerts: AlertRecord[] }>(`/alerts?${qs.toString()}`),
        apiFetch<{ workflows: ResponseWorkflow[] }>('/workflows'),
      ]);
      setAlerts(alRes.alerts);
      setWorkflows(wfRes.workflows);
      if (!selectedId && alRes.alerts.length > 0) {
        setSelectedId(alRes.alerts[0].id);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load alerts');
    } finally {
      setLoading(false);
    }
  }, [severityFilter, statusFilter, search, selectedId]);

  useEffect(() => {
    loadData();
  }, [loadData, wsSignal]);

  const selected = alerts.find((a) => a.id === selectedId) || alerts[0] || null;
  const parsedAi: AiAssessment | null = selected?.ai_assessment_json
    ? (JSON.parse(selected.ai_assessment_json) as AiAssessment)
    : null;

  async function handleRunAiTriage(alertId: string) {
    setTriageLoading(true);
    setError(null);
    setActionMessage(null);
    try {
      await apiFetch(`/alerts/${alertId}/triage`, { method: 'POST' });
      setActionMessage('Automated AI triage completed and saved to alert record.');
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'AI triage failed');
    } finally {
      setTriageLoading(false);
    }
  }

  async function handleStatusUpdate(alertId: string, status: string) {
    setError(null);
    try {
      await apiFetch(`/alerts/${alertId}`, {
        method: 'PATCH',
        body: JSON.stringify({ status }),
      });
      setActionMessage(`Alert status updated to ${status}.`);
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Status update failed');
    }
  }

  async function handleEscalateToIncident(alert: AlertRecord) {
    setError(null);
    try {
      const res = await apiFetch<{ incident: IncidentRecord }>('/incidents', {
        method: 'POST',
        body: JSON.stringify({
          title: `Escalated: ${alert.title}`,
          description: alert.description,
          severity: alert.severity,
          affectedAssets: [alert.affected_host],
          mitreTechniques: alert.mitre_technique ? [alert.mitre_technique] : [],
          relatedAlertIds: [alert.id],
        }),
      });
      await handleStatusUpdate(alert.id, 'escalated');
      setActionMessage(`Created incident ${res.incident.incident_number} from alert.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Escalation failed');
    }
  }

  async function handleRequestContainment(alert: AlertRecord, actionType: 'recommend_endpoint_isolation' | 'recommend_firewall_block') {
    setError(null);
    try {
      const target =
        actionType === 'recommend_endpoint_isolation'
          ? alert.affected_host
          : `${alert.source_ip || alert.destination_ip || 'Unknown IP'}`;
      await apiFetch('/workflows', {
        method: 'POST',
        body: JSON.stringify({
          alertId: alert.id,
          actionType,
          target,
          rationale: `Analyst requested ${actionType.replace(/_/g, ' ')} based on alert ${alert.id} (${alert.title}).`,
        }),
      });
      setActionMessage('Controlled response recommendation submitted for SOC Manager / Admin approval.');
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to request workflow');
    }
  }

  async function handleWorkflowDecision(wfId: string, decision: 'approved' | 'rejected') {
    setError(null);
    try {
      await apiFetch(`/workflows/${wfId}/decide`, {
        method: 'POST',
        body: JSON.stringify({ decision, decisionNote: `Reviewed by ${user.fullName}` }),
      });
      setActionMessage(`Response workflow ${decision} and recorded to audit log.`);
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Decision failed');
    }
  }

  const canApprove = user.permissions.includes('workflows:approve');

  return (
    <div className="space-y-6">
      <SectionHeader
        title="Live Alerts & Automated Triage"
        subtitle="AI-assisted alert classification, false-positive review, escalation, and human-approved response workflows."
      />

      {error && (
        <div className="p-3 rounded-lg border border-red-200 dark:border-red-800/70 bg-red-50 dark:bg-red-950/30 text-xs text-red-700 dark:text-red-300">
          {error}
        </div>
      )}
      {actionMessage && (
        <div className="p-3 rounded-lg border border-cyan-200 dark:border-cyan-800/70 bg-cyan-50 dark:bg-cyan-950/30 text-xs text-cyan-800 dark:text-cyan-200">
          {actionMessage}
        </div>
      )}

      {/* Filter Bar */}
      <div className="flex flex-wrap items-center gap-3">
        <div className="relative flex-1 min-w-[220px]">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filter alerts by title, host, or IP..."
            className="w-full pl-9 pr-3 py-2 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#0D1627]"
          />
        </div>
        <select
          value={severityFilter}
          onChange={(e) => setSeverityFilter(e.target.value)}
          className="px-3 py-2 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#0D1627]"
        >
          <option value="">All Severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>
        <select
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          className="px-3 py-2 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#0D1627]"
        >
          <option value="">All Statuses</option>
          <option value="open">Open</option>
          <option value="triaged">Triaged</option>
          <option value="investigating">Investigating</option>
          <option value="escalated">Escalated</option>
          <option value="false_positive">False Positive</option>
          <option value="resolved">Resolved</option>
        </select>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        {/* Alert List */}
        <Panel title={`Alert Queue (${alerts.length})`} className="lg:col-span-5">
          {loading ? (
            <LoadingRows count={5} />
          ) : alerts.length === 0 ? (
            <EmptyState title="No matching alerts" description="Adjust filters or await incoming SIEM detections." />
          ) : (
            <div className="space-y-2 max-h-[600px] overflow-y-auto pr-1">
              {alerts.map((al) => {
                const isSelected = selected?.id === al.id;
                return (
                  <button
                    key={al.id}
                    onClick={() => setSelectedId(al.id)}
                    className={`w-full text-left p-3.5 rounded-lg border transition-colors cursor-pointer ${
                      isSelected
                        ? 'border-cyan-500 bg-cyan-50/50 dark:bg-cyan-950/25'
                        : 'border-slate-200 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-slate-800/40'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <SeverityIndicator severity={al.severity} />
                      <span className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                        {al.priority} · {al.source_siem} · {al.is_demo ? 'DEMO' : 'LIVE'}
                      </span>
                    </div>
                    <div className="text-sm font-medium text-slate-900 dark:text-slate-100 mt-1.5">{al.title}</div>
                    <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400 mt-1">
                      {al.affected_host} · Status: {al.status} · Duplicates: {al.duplicate_count}
                    </div>
                  </button>
                );
              })}
            </div>
          )}
        </Panel>

        {/* Alert Inspector + AI Triage */}
        <Panel title="Alert Triage & Evidence Inspector" className="lg:col-span-7">
          {!selected ? (
            <EmptyState title="Select an alert" description="Choose an alert from the queue to inspect evidence and run AI triage." />
          ) : (
            <div className="space-y-5">
              <div>
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-3">
                    <SeverityIndicator severity={selected.severity} />
                    <span className="text-xs font-mono text-slate-500 dark:text-slate-400">
                      {selected.id} · Rule {selected.rule_id} · {selected.priority}
                    </span>
                  </div>
                  <span className="text-xs font-mono text-slate-500">{formatIsoShort(selected.detected_at)}</span>
                </div>
                <h3 className="text-base font-semibold text-slate-900 dark:text-slate-50 mt-2">{selected.title}</h3>
                <p className="text-sm text-slate-600 dark:text-slate-300 mt-1">{selected.description}</p>
              </div>

              <div className="grid grid-cols-2 sm:grid-cols-3 gap-3 text-xs border-y border-slate-200 dark:border-slate-800 py-3">
                <div>
                  <div className="text-slate-500">Affected Host</div>
                  <div className="font-mono font-medium text-slate-900 dark:text-slate-100 mt-0.5">{selected.affected_host}</div>
                </div>
                <div>
                  <div className="text-slate-500">Source IP</div>
                  <div className="font-mono font-medium text-slate-900 dark:text-slate-100 mt-0.5">{selected.source_ip || 'N/A'}</div>
                </div>
                <div>
                  <div className="text-slate-500">MITRE ATT&amp;CK</div>
                  <div className="font-mono font-medium text-cyan-600 dark:text-cyan-400 mt-0.5">{selected.mitre_technique || 'Unmapped'}</div>
                </div>
              </div>

              {/* Action Controls */}
              <div className="flex flex-wrap items-center gap-2">
                <button
                  onClick={() => handleRunAiTriage(selected.id)}
                  disabled={triageLoading}
                  className="px-3.5 py-2 text-xs font-medium rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-60"
                >
                  <Bot className="w-3.5 h-3.5" />
                  <span>{triageLoading ? 'Analyzing...' : 'Run AI Triage'}</span>
                </button>
                <button
                  onClick={() => handleEscalateToIncident(selected)}
                  className="px-3.5 py-2 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 inline-flex items-center gap-1.5 cursor-pointer"
                >
                  <FolderPlus className="w-3.5 h-3.5" />
                  <span>Escalate to Incident</span>
                </button>
                <button
                  onClick={() => handleRequestContainment(selected, 'recommend_endpoint_isolation')}
                  className="px-3 py-2 text-xs font-medium rounded-lg border border-orange-300 dark:border-orange-800/70 text-orange-700 dark:text-orange-300 hover:bg-orange-50 dark:hover:bg-orange-950/30 cursor-pointer"
                >
                  Recommend Host Isolation
                </button>
                <button
                  onClick={() => handleRequestContainment(selected, 'recommend_firewall_block')}
                  className="px-3 py-2 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                >
                  Recommend IP Block
                </button>
                <select
                  value={selected.status}
                  onChange={(e) => handleStatusUpdate(selected.id, e.target.value)}
                  className="ml-auto px-3 py-2 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900"
                >
                  <option value="open">Status: Open</option>
                  <option value="triaged">Status: Triaged</option>
                  <option value="investigating">Status: Investigating</option>
                  <option value="escalated">Status: Escalated</option>
                  <option value="false_positive">Status: False Positive</option>
                  <option value="resolved">Status: Resolved</option>
                </select>
              </div>

              {/* AI Assessment Display */}
              <div className="p-4 rounded-xl bg-slate-50 dark:bg-[#091120] border border-slate-200 dark:border-slate-800 space-y-3">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">AI Triage Assessment</span>
                  {parsedAi && (
                    <span className="text-xs font-mono tabular-nums text-cyan-600 dark:text-cyan-400">
                      Confidence: {parsedAi.confidence}% · FP Risk: {parsedAi.falsePositiveLikelihood}
                    </span>
                  )}
                </div>
                {parsedAi ? (
                  <>
                    <p className="text-xs text-slate-700 dark:text-slate-300 leading-relaxed">{parsedAi.summary}</p>
                    <div>
                      <div className="text-[11px] font-medium text-slate-500 mb-1">Supporting Evidence</div>
                      <ul className="list-disc pl-4 text-xs text-slate-600 dark:text-slate-300 space-y-0.5">
                        {parsedAi.evidence.map((ev, idx) => (
                          <li key={idx}>{ev}</li>
                        ))}
                      </ul>
                    </div>
                    <div className="text-xs text-slate-800 dark:text-slate-200 pt-1">
                      <span className="font-medium">Recommended Next Step: </span>
                      {parsedAi.recommendedAction}
                    </div>
                  </>
                ) : (
                  <p className="text-xs text-slate-500">
                    No AI assessment cached yet. Click "Run AI Triage" to evaluate correlated events and false-positive likelihood.
                  </p>
                )}
              </div>
            </div>
          )}
        </Panel>
      </div>

      {/* Controlled Response Approval Queue */}
      <Panel
        title="Controlled Response Workflow Queue"
        subtitle="Containment actions require explicit human authorization from SOC Manager or Administrator — never auto-executed."
      >
        {workflows.length === 0 ? (
          <EmptyState title="No response workflows pending" description="Recommendations submitted by analysts appear here for approval." />
        ) : (
          <div className="space-y-3">
            {workflows.map((wf) => (
              <div
                key={wf.id}
                className="p-3.5 rounded-lg border border-slate-200 dark:border-slate-800 flex flex-col md:flex-row md:items-center justify-between gap-4"
              >
                <div className="space-y-1">
                  <div className="flex items-center gap-2 text-xs">
                    <ShieldAlert className="w-4 h-4 text-orange-500" />
                    <span className="font-semibold text-slate-900 dark:text-slate-100 uppercase tracking-tight">
                      {wf.action_type.replace(/_/g, ' ')}
                    </span>
                    <span className="text-slate-500">·</span>
                    <span className="font-mono text-cyan-600 dark:text-cyan-400">{wf.target}</span>
                    <span className="text-slate-500">·</span>
                    <span className="font-mono text-slate-600 dark:text-slate-300">{wf.status}</span>
                  </div>
                  <p className="text-xs text-slate-600 dark:text-slate-300">{wf.rationale}</p>
                  <div className="text-[11px] text-slate-500">
                    Requested by {wf.requested_by} · {formatIsoShort(wf.created_at)}
                    {wf.approved_by ? ` · Decided by ${wf.approved_by}` : ''}
                  </div>
                </div>

                {wf.status === 'pending_approval' && (
                  <div className="flex items-center gap-2 shrink-0">
                    <button
                      disabled={!canApprove}
                      onClick={() => handleWorkflowDecision(wf.id, 'approved')}
                      title={canApprove ? 'Approve response action' : 'Requires SOC Manager or Administrator role'}
                      className="px-3 py-1.5 text-xs font-medium rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 text-white inline-flex items-center gap-1 cursor-pointer"
                    >
                      <CheckCircle className="w-3.5 h-3.5" />
                      <span>Approve</span>
                    </button>
                    <button
                      disabled={!canApprove}
                      onClick={() => handleWorkflowDecision(wf.id, 'rejected')}
                      className="px-3 py-1.5 text-xs font-medium rounded-lg border border-red-300 dark:border-red-800 text-red-600 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/30 disabled:opacity-40 inline-flex items-center gap-1 cursor-pointer"
                    >
                      <XCircle className="w-3.5 h-3.5" />
                      <span>Reject</span>
                    </button>
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </Panel>
    </div>
  );
}

export function IncidentManagementModule({ wsSignal }: { wsSignal: number }) {
  const [incidents, setIncidents] = useState<IncidentRecord[]>([]);
  const [evidenceList, setEvidenceList] = useState<EvidenceRecord[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [showCreate, setShowCreate] = useState(false);
  const [newTitle, setNewTitle] = useState('');
  const [newDesc, setNewDesc] = useState('');
  const [newSeverity, setNewSeverity] = useState('high');
  const [noteInput, setNoteInput] = useState('');
  const [evTitle, setEvTitle] = useState('');
  const [evContent, setEvContent] = useState('');
  const [error, setError] = useState<string | null>(null);

  const loadIncidents = useCallback(async () => {
    setLoading(true);
    try {
      const res = await apiFetch<{ incidents: IncidentRecord[]; evidence: EvidenceRecord[] }>('/incidents');
      setIncidents(res.incidents);
      setEvidenceList(res.evidence);
      if (!selectedId && res.incidents.length > 0) {
        setSelectedId(res.incidents[0].id);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load incidents');
    } finally {
      setLoading(false);
    }
  }, [selectedId]);

  useEffect(() => {
    loadIncidents();
  }, [loadIncidents, wsSignal]);

  const selected = incidents.find((i) => i.id === selectedId) || incidents[0] || null;
  const timeline: IncidentTimelineItem[] = selected ? JSON.parse(selected.timeline_json || '[]') : [];
  const relatedEvidence = evidenceList.filter((e) => e.incident_id === selected?.id);

  async function handleCreateIncident(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      const res = await apiFetch<{ incident: IncidentRecord }>('/incidents', {
        method: 'POST',
        body: JSON.stringify({ title: newTitle, description: newDesc, severity: newSeverity }),
      });
      setShowCreate(false);
      setNewTitle('');
      setNewDesc('');
      setSelectedId(res.incident.id);
      await loadIncidents();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create incident');
    }
  }

  async function handleTransition(status: IncidentRecord['status']) {
    if (!selected) return;
    setError(null);
    try {
      await apiFetch(`/incidents/${selected.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ status }),
      });
      await loadIncidents();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update status');
    }
  }

  async function handleAddNote(e: React.FormEvent) {
    e.preventDefault();
    if (!selected || !noteInput.trim()) return;
    setError(null);
    try {
      await apiFetch(`/incidents/${selected.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ note: noteInput }),
      });
      setNoteInput('');
      await loadIncidents();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to add note');
    }
  }

  async function handleAddEvidence(e: React.FormEvent) {
    e.preventDefault();
    if (!selected || !evTitle.trim() || !evContent.trim()) return;
    setError(null);
    try {
      await apiFetch(`/incidents/${selected.id}/evidence`, {
        method: 'POST',
        body: JSON.stringify({ title: evTitle, content: evContent, type: 'analyst_finding' }),
      });
      setEvTitle('');
      setEvContent('');
      await loadIncidents();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to attach evidence');
    }
  }

  const lifecycle: IncidentRecord['status'][] = ['New', 'Investigating', 'Contained', 'Resolved', 'Closed'];

  return (
    <div className="space-y-6">
      <SectionHeader
        title="Incident Management Workspace"
        subtitle="Full case lifecycle (New → Investigating → Contained → Resolved → Closed) with forensic timeline and evidence custody."
        action={
          <button
            onClick={() => setShowCreate((s) => !s)}
            className="px-3.5 py-2 text-xs font-medium rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white inline-flex items-center gap-1.5 cursor-pointer"
          >
            <FilePlus2 className="w-3.5 h-3.5" />
            <span>New Incident</span>
          </button>
        }
      />

      {error && (
        <div className="p-3 rounded-lg border border-red-200 dark:border-red-800/70 bg-red-50 dark:bg-red-950/30 text-xs text-red-700 dark:text-red-300">
          {error}
        </div>
      )}

      {showCreate && (
        <Panel title="Create New Security Incident">
          <form onSubmit={handleCreateIncident} className="space-y-3">
            <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
              <input
                value={newTitle}
                onChange={(e) => setNewTitle(e.target.value)}
                placeholder="Incident title"
                required
                className="md:col-span-2 px-3 py-2 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900"
              />
              <select
                value={newSeverity}
                onChange={(e) => setNewSeverity(e.target.value)}
                className="px-3 py-2 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900"
              >
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </select>
            </div>
            <textarea
              rows={3}
              value={newDesc}
              onChange={(e) => setNewDesc(e.target.value)}
              placeholder="Initial scope, affected assets, and observed indicators..."
              required
              className="w-full px-3 py-2 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900"
            />
            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setShowCreate(false)}
                className="px-3 py-1.5 text-xs rounded-lg border border-slate-200 dark:border-slate-700 cursor-pointer"
              >
                Cancel
              </button>
              <button type="submit" className="px-4 py-1.5 text-xs font-medium rounded-lg bg-cyan-600 text-white cursor-pointer">
                Create Case
              </button>
            </div>
          </form>
        </Panel>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <Panel title={`Incidents (${incidents.length})`} className="lg:col-span-4">
          {loading ? (
            <LoadingRows count={4} />
          ) : (
            <div className="space-y-2">
              {incidents.map((inc) => (
                <button
                  key={inc.id}
                  onClick={() => setSelectedId(inc.id)}
                  className={`w-full text-left p-3.5 rounded-lg border transition-colors cursor-pointer ${
                    selected?.id === inc.id
                      ? 'border-cyan-500 bg-cyan-50/50 dark:bg-cyan-950/25'
                      : 'border-slate-200 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-slate-800/40'
                  }`}
                >
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-mono text-cyan-600 dark:text-cyan-400">{inc.incident_number}</span>
                    <SeverityIndicator severity={inc.severity} />
                  </div>
                  <div className="text-sm font-medium text-slate-900 dark:text-slate-100 mt-1">{inc.title}</div>
                  <div className="text-[11px] text-slate-500 mt-1">
                    Stage: {inc.status} · Lead: {inc.lead_analyst || 'Unassigned'}
                  </div>
                </button>
              ))}
            </div>
          )}
        </Panel>

        <Panel title="Case Investigation & Timeline" className="lg:col-span-8">
          {!selected ? (
            <EmptyState title="Select an incident" description="Choose an incident to review timeline and evidence." />
          ) : (
            <div className="space-y-5">
              <div>
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-xs font-mono text-cyan-600 dark:text-cyan-400">
                    {selected.incident_number} · {selected.is_demo ? 'DEMO DATA' : 'LIVE CASE'}
                  </span>
                  <SeverityIndicator severity={selected.severity} />
                </div>
                <h3 className="text-base font-semibold text-slate-900 dark:text-slate-50 mt-1">{selected.title}</h3>
                <p className="text-xs text-slate-600 dark:text-slate-300 mt-1 leading-relaxed">{selected.description}</p>
              </div>

              {/* Manual Lifecycle Stepper */}
              <div>
                <div className="text-[11px] font-medium text-slate-500 mb-2">
                  Incident Lifecycle (Human-controlled transitions only)
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {lifecycle.map((stage) => (
                    <button
                      key={stage}
                      onClick={() => handleTransition(stage)}
                      className={`px-3 py-1.5 text-xs font-medium rounded-lg border transition-colors cursor-pointer ${
                        selected.status === stage
                          ? 'bg-cyan-600 border-cyan-600 text-white'
                          : 'border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800'
                      }`}
                    >
                      {stage}
                    </button>
                  ))}
                </div>
              </div>

              {/* Timeline */}
              <div>
                <h4 className="text-xs font-semibold text-slate-800 dark:text-slate-200 mb-2">Investigation Timeline</h4>
                <div className="space-y-2 border-l border-slate-200 dark:border-slate-800 pl-4">
                  {timeline.map((item) => (
                    <div key={item.id} className="text-xs">
                      <div className="font-mono text-[11px] text-slate-500">
                        {formatIsoShort(item.timestamp)} · {item.actor}
                      </div>
                      <div className="text-slate-800 dark:text-slate-200 mt-0.5">{item.action}</div>
                    </div>
                  ))}
                </div>

                <form onSubmit={handleAddNote} className="mt-3 flex gap-2">
                  <input
                    value={noteInput}
                    onChange={(e) => setNoteInput(e.target.value)}
                    placeholder="Append analyst investigation note..."
                    className="flex-1 px-3 py-2 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900"
                  />
                  <button type="submit" className="px-3.5 py-2 text-xs font-medium rounded-lg bg-cyan-600 text-white cursor-pointer">
                    Log Note
                  </button>
                </form>
              </div>

              {/* Evidence */}
              <div className="pt-4 border-t border-slate-200 dark:border-slate-800">
                <h4 className="text-xs font-semibold text-slate-800 dark:text-slate-200 mb-2">
                  Evidence Custody ({relatedEvidence.length})
                </h4>
                <div className="space-y-2 mb-3">
                  {relatedEvidence.map((ev) => (
                    <div key={ev.id} className="p-3 rounded-lg bg-slate-50 dark:bg-[#091120] border border-slate-200 dark:border-slate-800 text-xs">
                      <div className="font-medium text-slate-900 dark:text-slate-100">{ev.title}</div>
                      <div className="font-mono text-[11px] text-slate-600 dark:text-slate-300 mt-1 break-all">{ev.content}</div>
                      <div className="text-[11px] text-slate-500 mt-1">
                        Collected by {ev.collected_by} · {formatIsoShort(ev.created_at)}
                      </div>
                    </div>
                  ))}
                </div>

                <form onSubmit={handleAddEvidence} className="grid grid-cols-1 md:grid-cols-3 gap-2">
                  <input
                    value={evTitle}
                    onChange={(e) => setEvTitle(e.target.value)}
                    placeholder="Evidence title (e.g. Memory Dump SHA256)"
                    className="px-3 py-2 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900"
                  />
                  <input
                    value={evContent}
                    onChange={(e) => setEvContent(e.target.value)}
                    placeholder="Evidence artifact, hash, or log extract"
                    className="px-3 py-2 text-xs font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900"
                  />
                  <button
                    type="submit"
                    className="px-3 py-2 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                  >
                    Attach Evidence
                  </button>
                </form>
              </div>
            </div>
          )}
        </Panel>
      </div>
    </div>
  );
}
