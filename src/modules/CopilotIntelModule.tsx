import React, { useCallback, useEffect, useState } from 'react';
import { BookOpen, Bot, Send, ShieldCheck, Sparkles } from 'lucide-react';
import { apiFetch } from '../lib/api';
import { EmptyState, LoadingRows, Panel, SectionHeader, formatIsoShort } from '../components/UiPrimitives';
import type { AlertRecord, IncidentRecord, ThreatIndicator } from '../types/soc';

interface CopilotMessage {
  id: string;
  role: 'analyst' | 'copilot';
  content: string;
  modelUsed?: string;
  providerMode?: string;
  knowledgeSources?: Array<{ id: string; title: string; category: string }>;
  timestamp: string;
}

const EXAMPLE_PROMPTS = [
  'Explain this security alert.',
  'Investigate repeated failed login attempts.',
  'What does MITRE technique T1110 mean?',
  'Summarize this incident timeline.',
  'Which endpoint has the highest risk?',
  'Generate a SOC incident report.',
];

export function AiCopilotModule() {
  const [question, setQuestion] = useState('');
  const [alerts, setAlerts] = useState<AlertRecord[]>([]);
  const [incidents, setIncidents] = useState<IncidentRecord[]>([]);
  const [selectedAlertId, setSelectedAlertId] = useState('');
  const [selectedIncidentId, setSelectedIncidentId] = useState('');
  const [messages, setMessages] = useState<CopilotMessage[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    Promise.all([
      apiFetch<{ alerts: AlertRecord[] }>('/alerts'),
      apiFetch<{ incidents: IncidentRecord[] }>('/incidents'),
    ])
      .then(([alRes, incRes]) => {
        setAlerts(alRes.alerts);
        setIncidents(incRes.incidents);
        if (alRes.alerts.length > 0) setSelectedAlertId(alRes.alerts[0].id);
        if (incRes.incidents.length > 0) setSelectedIncidentId(incRes.incidents[0].id);
      })
      .catch(() => {});
  }, []);

  async function askCopilot(promptText: string) {
    if (!promptText.trim()) return;
    setError(null);
    const userMsg: CopilotMessage = {
      id: `m_${Date.now()}`,
      role: 'analyst',
      content: promptText.trim(),
      timestamp: new Date().toISOString(),
    };
    setMessages((prev) => [...prev, userMsg]);
    setQuestion('');
    setLoading(true);

    try {
      const res = await apiFetch<{
        answer: string;
        knowledgeSources: Array<{ id: string; title: string; category: string }>;
        modelUsed: string;
        providerMode: string;
        generatedAt: string;
      }>('/ai/copilot', {
        method: 'POST',
        body: JSON.stringify({
          question: promptText.trim(),
          alertId: selectedAlertId || undefined,
          incidentId: selectedIncidentId || undefined,
        }),
      });

      setMessages((prev) => [
        ...prev,
        {
          id: `c_${Date.now()}`,
          role: 'copilot',
          content: res.answer,
          modelUsed: res.modelUsed,
          providerMode: res.providerMode,
          knowledgeSources: res.knowledgeSources,
          timestamp: res.generatedAt,
        },
      ]);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Copilot request failed');
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="space-y-6">
      <SectionHeader
        title="AI SOC Copilot"
        subtitle="Evidence-grounded security analyst assistant with RAG over approved playbooks and prompt-injection isolation."
      />

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        {/* Context & Prompts */}
        <Panel title="Investigation Context & RAG" className="lg:col-span-4 space-y-4">
          <div className="p-3 rounded-lg bg-slate-50 dark:bg-[#091120] border border-slate-200 dark:border-slate-800 text-xs text-slate-600 dark:text-slate-300 flex items-start gap-2">
            <ShieldCheck className="w-4 h-4 text-emerald-500 shrink-0 mt-0.5" />
            <span>
              Untrusted logs are fenced inside telemetry delimiters so embedded payload text cannot hijack Copilot instructions.
            </span>
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
              Attach Alert Context
            </label>
            <select
              value={selectedAlertId}
              onChange={(e) => setSelectedAlertId(e.target.value)}
              className="w-full px-3 py-2 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900"
            >
              <option value="">None</option>
              {alerts.map((al) => (
                <option key={al.id} value={al.id}>
                  [{al.severity.toUpperCase()}] {al.title}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
              Attach Incident Context
            </label>
            <select
              value={selectedIncidentId}
              onChange={(e) => setSelectedIncidentId(e.target.value)}
              className="w-full px-3 py-2 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900"
            >
              <option value="">None</option>
              {incidents.map((inc) => (
                <option key={inc.id} value={inc.id}>
                  {inc.incident_number} — {inc.title}
                </option>
              ))}
            </select>
          </div>

          <div>
            <div className="text-xs font-medium text-slate-700 dark:text-slate-300 mb-2">
              Standard Analyst Prompts
            </div>
            <div className="space-y-1.5">
              {EXAMPLE_PROMPTS.map((p) => (
                <button
                  key={p}
                  onClick={() => askCopilot(p)}
                  disabled={loading}
                  className="w-full text-left px-3 py-2 text-xs rounded-lg border border-slate-200 dark:border-slate-800 hover:border-cyan-500/60 hover:bg-cyan-50/40 dark:hover:bg-cyan-950/20 text-slate-700 dark:text-slate-300 transition-colors cursor-pointer"
                >
                  {p}
                </button>
              ))}
            </div>
          </div>
        </Panel>

        {/* Conversation */}
        <Panel title="Analyst Investigation Session" className="lg:col-span-8 flex flex-col">
          <div className="flex-1 min-h-[380px] max-h-[540px] overflow-y-auto space-y-4 pr-1 mb-4">
            {messages.length === 0 ? (
              <EmptyState
                title="Ready for SOC investigation"
                description="Select an alert or incident context on the left and ask a question or click one of the standard analyst prompts."
              />
            ) : (
              messages.map((m) => (
                <div
                  key={m.id}
                  className={`p-4 rounded-xl border ${
                    m.role === 'analyst'
                      ? 'bg-cyan-50/60 dark:bg-cyan-950/25 border-cyan-200 dark:border-cyan-900/60 ml-8'
                      : 'bg-slate-50 dark:bg-[#091120] border-slate-200 dark:border-slate-800 mr-4'
                  }`}
                >
                  <div className="flex items-center justify-between text-[11px] text-slate-500 mb-1.5">
                    <span className="font-medium text-slate-700 dark:text-slate-300 inline-flex items-center gap-1.5">
                      {m.role === 'copilot' ? <Bot className="w-3.5 h-3.5 text-cyan-500" /> : <Sparkles className="w-3.5 h-3.5" />}
                      {m.role === 'copilot' ? `AI SOC Copilot (${m.modelUsed} · ${m.providerMode})` : 'SOC Analyst'}
                    </span>
                    <span className="font-mono">{formatIsoShort(m.timestamp)}</span>
                  </div>
                  <div className="text-xs text-slate-800 dark:text-slate-200 whitespace-pre-wrap leading-relaxed">
                    {m.content}
                  </div>
                  {m.knowledgeSources && m.knowledgeSources.length > 0 && (
                    <div className="mt-3 pt-2.5 border-t border-slate-200 dark:border-slate-800 text-[11px] text-slate-500 flex flex-wrap items-center gap-2">
                      <BookOpen className="w-3.5 h-3.5 text-cyan-500" />
                      <span>RAG Sources:</span>
                      {m.knowledgeSources.map((ks) => (
                        <span key={ks.id} className="font-medium text-slate-700 dark:text-slate-300">
                          {ks.title}
                        </span>
                      ))}
                    </div>
                  )}
                </div>
              ))
            )}
          </div>

          {error && (
            <div className="mb-3 p-3 rounded-lg bg-red-50 dark:bg-red-950/30 border border-red-200 dark:border-red-800 text-xs text-red-700 dark:text-red-300">
              {error}
            </div>
          )}

          <form
            onSubmit={(e) => {
              e.preventDefault();
              askCopilot(question);
            }}
            className="flex gap-2 pt-3 border-t border-slate-200 dark:border-slate-800"
          >
            <input
              value={question}
              onChange={(e) => setQuestion(e.target.value)}
              placeholder="Ask AI SOC Copilot about alerts, logs, MITRE ATT&CK, or incident timelines..."
              className="flex-1 px-3.5 py-2.5 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900"
            />
            <button
              type="submit"
              disabled={loading || !question.trim()}
              className="px-4 py-2.5 text-xs font-medium rounded-lg bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-white inline-flex items-center gap-1.5 cursor-pointer"
            >
              <Send className="w-3.5 h-3.5" />
              <span>{loading ? 'Analyzing...' : 'Send'}</span>
            </button>
          </form>
        </Panel>
      </div>
    </div>
  );
}

export function ThreatIntelligenceModule() {
  const [indicators, setIndicators] = useState<ThreatIndicator[]>([]);
  const [externalConfigured, setExternalConfigured] = useState(false);
  const [loading, setLoading] = useState(true);
  const [rawText, setRawText] = useState('');
  const [extractResult, setExtractResult] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadIocs = useCallback(async () => {
    setLoading(true);
    try {
      const res = await apiFetch<{ indicators: ThreatIndicator[]; externalLookupConfigured: boolean }>('/threat-intelligence');
      setIndicators(res.indicators);
      setExternalConfigured(res.externalLookupConfigured);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load threat intelligence');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadIocs();
  }, [loadIocs]);

  async function handleExtract(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setExtractResult(null);
    try {
      const res = await apiFetch<{ extractedCount: number; mitreTechniques: string[] }>('/threat-intelligence/extract', {
        method: 'POST',
        body: JSON.stringify({ rawText }),
      });
      setExtractResult(
        `Extracted and stored ${res.extractedCount} indicators${res.mitreTechniques.length ? ` (MITRE: ${res.mitreTechniques.join(', ')})` : ''}.`
      );
      setRawText('');
      await loadIocs();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Extraction failed');
    }
  }

  return (
    <div className="space-y-6">
      <SectionHeader
        title="AI Threat Intelligence & IOC Extraction"
        subtitle="Extract IPs, domains, hashes, and MITRE ATT&CK techniques. External reputation lookups are never fabricated when unconfigured."
      />

      <div className="p-3.5 rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0D1627] text-xs flex flex-wrap items-center justify-between gap-2">
        <span className="font-medium text-slate-800 dark:text-slate-200">
          External Reputation Provider Status:{' '}
          <span className={externalConfigured ? 'text-emerald-600 dark:text-emerald-400' : 'text-amber-600 dark:text-amber-400'}>
            {externalConfigured ? 'CONFIGURED' : 'NOT CONFIGURED (THREAT_INTEL_PROVIDER_KEY unset)'}
          </span>
        </span>
        <span className="text-slate-500">
          Newly extracted IOCs are marked &quot;unverified_external&quot; until an authorized feed is linked.
        </span>
      </div>

      <Panel title="Extract IOCs from Unstructured Telemetry" subtitle="Paste raw threat advisories, email headers, or firewall dumps">
        <form onSubmit={handleExtract} className="space-y-3">
          <textarea
            rows={3}
            value={rawText}
            onChange={(e) => setRawText(e.target.value)}
            placeholder="Example: Observed callback to 203.0.113.88 and staging domain login-verify-portal.example (T1071.001), SHA256: 4f8b9c2d1e0a3b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c"
            className="w-full px-3 py-2 text-xs font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900"
          />
          <div className="flex items-center justify-between">
            <span className="text-xs text-cyan-600 dark:text-cyan-400">{extractResult || error || ''}</span>
            <button type="submit" className="px-4 py-2 text-xs font-medium rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white cursor-pointer">
              Extract &amp; Classify IOCs
            </button>
          </div>
        </form>
      </Panel>

      <Panel title={`Indicators of Compromise (${indicators.length})`}>
        {loading ? (
          <LoadingRows count={4} />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                  <th className="py-2 text-left font-medium">Type</th>
                  <th className="py-2 text-left font-medium">Indicator</th>
                  <th className="py-2 text-left font-medium">Classification</th>
                  <th className="py-2 text-left font-medium">Reputation</th>
                  <th className="py-2 text-left font-medium">Provider / Source</th>
                  <th className="py-2 text-right font-medium">Confidence</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
                {indicators.map((ti) => (
                  <tr key={ti.id}>
                    <td className="py-2.5 pr-3 font-mono uppercase text-cyan-600 dark:text-cyan-400">{ti.ioc_type}</td>
                    <td className="py-2.5 pr-3 font-mono text-slate-900 dark:text-slate-100 break-all">{ti.indicator}</td>
                    <td className="py-2.5 pr-3 text-slate-700 dark:text-slate-300">{ti.classification}</td>
                    <td className="py-2.5 pr-3 font-mono text-slate-600 dark:text-slate-300">{ti.reputation_status}</td>
                    <td className="py-2.5 pr-3 text-slate-500 dark:text-slate-400">
                      {ti.provider_source} {ti.is_demo ? '· DEMO' : ''}
                    </td>
                    <td className="py-2.5 text-right font-mono tabular-nums">{ti.confidence}%</td>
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
