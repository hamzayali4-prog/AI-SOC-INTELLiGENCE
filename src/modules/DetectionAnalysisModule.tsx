import React, { useEffect, useState } from 'react';
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { Cpu, FileSearch, MailWarning, Network, ShieldAlert, Upload } from 'lucide-react';
import { apiFetch } from '../lib/api';
import { DataClassificationBanner, LoadingRows, Panel, SectionHeader, SeverityIndicator, formatIsoShort } from '../components/UiPrimitives';
import type { SecurityEvent } from '../types/soc';

export function NetworkAnalyticsModule() {
  const [data, setData] = useState<{
    dataMode: string;
    protocolDistribution: Array<{ protocol: string; bytesMB: number; sessions: number }>;
    networkEvents: SecurityEvent[];
  } | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    apiFetch<{
      dataMode: string;
      protocolDistribution: Array<{ protocol: string; bytesMB: number; sessions: number }>;
      networkEvents: SecurityEvent[];
    }>('/network-analytics')
      .then(setData)
      .finally(() => setLoading(false));
  }, []);

  return (
    <div className="space-y-6">
      <SectionHeader
        title="Network Anomaly Analytics"
        subtitle="Zeek connection metadata, Suricata IDS alerts, and unusual egress volume tracking."
      />
      {data && <DataClassificationBanner label={data.dataMode} />}
      {loading || !data ? (
        <LoadingRows count={4} />
      ) : (
        <>
          <Panel title="Protocol Volume & Session Distribution" subtitle="Observed across Zeek & Suricata sensors">
            <div className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={data.protocolDistribution}>
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.15)" />
                  <XAxis dataKey="protocol" stroke="#64748B" fontSize={12} />
                  <YAxis stroke="#64748B" fontSize={12} />
                  <Tooltip contentStyle={{ backgroundColor: '#0D1627', borderColor: '#1E293B', color: '#F1F5F9', fontSize: '12px' }} />
                  <Bar dataKey="bytesMB" name="Transfer (MB)" fill="#06B6D4" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </Panel>

          <Panel title="Zeek & Suricata Network Alerts">
            <div className="overflow-x-auto">
              <table className="w-full text-xs">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                    <th className="py-2 text-left font-medium">Sensor</th>
                    <th className="py-2 text-left font-medium">Severity</th>
                    <th className="py-2 text-left font-medium">Source → Destination</th>
                    <th className="py-2 text-left font-medium">Finding</th>
                    <th className="py-2 text-right font-medium">Timestamp</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
                  {data.networkEvents.map((ev) => (
                    <tr key={ev.id}>
                      <td className="py-2.5 pr-3 font-medium">{ev.source_siem}</td>
                      <td className="py-2.5 pr-3">
                        <SeverityIndicator severity={ev.severity} />
                      </td>
                      <td className="py-2.5 pr-3 font-mono">
                        {ev.source_ip || '?'} → {ev.destination_ip || '?'}
                      </td>
                      <td className="py-2.5 pr-3">{ev.message}</td>
                      <td className="py-2.5 text-right font-mono text-slate-500">{formatIsoShort(ev.timestamp)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Panel>
        </>
      )}
    </div>
  );
}

export function IntrusionDetectionModule() {
  const [flow, setFlow] = useState({
    srcPort: 51422,
    dstPort: 8443,
    protocol: 'TCP' as 'TCP' | 'UDP' | 'ICMP',
    durationSec: 42,
    packetsOut: 14800,
    packetsIn: 190,
    bytesOut: 192937984,
    bytesIn: 14280,
    synCount: 4,
    rstCount: 0,
  });
  const [result, setResult] = useState<{
    classification: string;
    anomalyScore: number;
    confidence: number;
    detectedPattern: string;
    featureContributions: Array<{ feature: string; value: string; impact: string }>;
    benchmarkNotice: string;
  } | null>(null);
  const [loading, setLoading] = useState(false);

  async function evaluateFlow(e?: React.FormEvent) {
    if (e) e.preventDefault();
    setLoading(true);
    try {
      const res = await apiFetch<{ result: typeof result }>('/ml-ids/evaluate', {
        method: 'POST',
        body: JSON.stringify(flow),
      });
      setResult(res.result);
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="space-y-6">
      <SectionHeader
        title="Machine Learning Intrusion Detection"
        subtitle="CIC-IDS2017 / UNSW-NB15 flow feature analyzer for benign vs suspicious network classification."
      />

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <Panel title="Network Flow Feature Vector" subtitle="Load a traffic preset or customize flow telemetry" className="lg:col-span-6">
          <div className="flex flex-wrap gap-2 mb-4">
            <button
              type="button"
              onClick={() =>
                setFlow({ srcPort: 52100, dstPort: 443, protocol: 'TCP', durationSec: 8, packetsOut: 22, packetsIn: 28, bytesOut: 3200, bytesIn: 29400, synCount: 1, rstCount: 0 })
              }
              className="px-2.5 py-1.5 text-xs rounded-lg border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
            >
              Preset: Normal HTTPS
            </button>
            <button
              type="button"
              onClick={() =>
                setFlow({ srcPort: 51422, dstPort: 8443, protocol: 'TCP', durationSec: 42, packetsOut: 14800, packetsIn: 190, bytesOut: 192937984, bytesIn: 14280, synCount: 4, rstCount: 0 })
              }
              className="px-2.5 py-1.5 text-xs rounded-lg border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
            >
              Preset: Asymmetric Egress
            </button>
            <button
              type="button"
              onClick={() =>
                setFlow({ srcPort: 49200, dstPort: 3389, protocol: 'TCP', durationSec: 3, packetsOut: 240, packetsIn: 12, bytesOut: 14400, bytesIn: 720, synCount: 220, rstCount: 180 })
              }
              className="px-2.5 py-1.5 text-xs rounded-lg border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
            >
              Preset: SYN Probe / Scan
            </button>
          </div>

          <form onSubmit={evaluateFlow} className="grid grid-cols-2 gap-3 text-xs">
            {[
              ['dstPort', 'Destination Port'],
              ['durationSec', 'Duration (sec)'],
              ['packetsOut', 'Packets Out'],
              ['packetsIn', 'Packets In'],
              ['bytesOut', 'Bytes Out'],
              ['bytesIn', 'Bytes In'],
              ['synCount', 'SYN Flag Count'],
              ['rstCount', 'RST Flag Count'],
            ].map(([key, label]) => (
              <div key={key}>
                <label className="block text-slate-500 mb-1">{label}</label>
                <input
                  type="number"
                  value={flow[key as keyof typeof flow]}
                  onChange={(e) => setFlow({ ...flow, [key]: Number(e.target.value) })}
                  className="w-full px-3 py-2 font-mono tabular-nums rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900"
                />
              </div>
            ))}
            <div className="col-span-2 pt-2">
              <button
                type="submit"
                disabled={loading}
                className="w-full py-2.5 px-4 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-medium inline-flex items-center justify-center gap-2 cursor-pointer"
              >
                <Cpu className="w-4 h-4" />
                <span>{loading ? 'Evaluating Flow...' : 'Run Intrusion Detection Model'}</span>
              </button>
            </div>
          </form>
        </Panel>

        <Panel title="Model Classification & Feature Attribution" className="lg:col-span-6">
          {!result ? (
            <div className="py-12 text-center text-xs text-slate-500">
              Select a preset or input flow metrics and run the ML model to inspect anomaly confidence and feature weights.
            </div>
          ) : (
            <div className="space-y-4">
              <div className="p-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#091120] flex items-center justify-between">
                <div>
                  <div className="text-xs text-slate-500">Classification</div>
                  <div
                    className={`text-lg font-semibold mt-0.5 ${
                      result.classification.includes('Suspicious')
                        ? 'text-red-600 dark:text-red-400'
                        : 'text-emerald-600 dark:text-emerald-400'
                    }`}
                  >
                    {result.classification}
                  </div>
                  <div className="text-xs text-slate-600 dark:text-slate-300 mt-1">{result.detectedPattern}</div>
                </div>
                <div className="text-right font-mono tabular-nums">
                  <div className="text-2xl font-bold">{result.anomalyScore}/100</div>
                  <div className="text-xs text-slate-500">Confidence: {result.confidence}%</div>
                </div>
              </div>

              <div>
                <h4 className="text-xs font-semibold text-slate-700 dark:text-slate-300 mb-2">Feature Contributions</h4>
                <div className="space-y-2">
                  {result.featureContributions.map((fc, idx) => (
                    <div key={idx} className="flex items-center justify-between text-xs p-2.5 rounded-lg border border-slate-200 dark:border-slate-800">
                      <span className="font-medium">{fc.feature}</span>
                      <span className="font-mono text-slate-600 dark:text-slate-300">
                        {fc.value} · impact: {fc.impact}
                      </span>
                    </div>
                  ))}
                </div>
              </div>

              <div className="p-3 rounded-lg bg-amber-50/70 dark:bg-amber-950/30 border border-amber-200 dark:border-amber-800/60 text-xs text-amber-900 dark:text-amber-200">
                {result.benchmarkNotice}
              </div>
            </div>
          )}
        </Panel>
      </div>
    </div>
  );
}

const SAMPLE_PHISHING_EMAIL = `From: "Treasury Wire Compliance" <security-notice@meridian-corp.example>
Reply-To: urgent-desk@verify-treasury-settlement.example
Subject: URGENT ACTION REQUIRED: SWIFT Gateway Verification Expires in 24 Hours
Received-SPF: softfail
Authentication-Results: spf=softfail dkim=fail dmarc=fail

Dear Treasury Analyst,
Your privileged settlement token requires immediate verification or your account will be suspended.
Please verify your password via the secure link below:
http://198.51.100.99/login/verify-swift-token`;

export function PhishingDetectionModule() {
  const [rawEmail, setRawEmail] = useState(SAMPLE_PHISHING_EMAIL);
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<{
    staticSignals: {
      senderDomain: string;
      replyToMismatch: boolean;
      extractedUrls: Array<{ url: string; domain: string; flags: string[] }>;
      authHeaderSignals: { spf: string; dkim: string; dmarc: string };
      urgencyMatches: string[];
      staticRiskScore: number;
    };
    aiAssessment: {
      verdict?: string;
      aiRiskScore?: number;
      languageIndicators?: string[];
      reasoning?: string;
      recommendedAction?: string;
    } | null;
    aiError: string | null;
  } | null>(null);

  function handleEmlUpload(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result === 'string') setRawEmail(reader.result);
    };
    reader.readAsText(file);
  }

  async function runAnalysis() {
    setLoading(true);
    try {
      const res = await apiFetch<typeof result>('/phishing/analyze', {
        method: 'POST',
        body: JSON.stringify({ rawEmail, useAi: true }),
      });
      setResult(res);
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="space-y-6">
      <SectionHeader
        title="AI Phishing Email Detector"
        subtitle="Safe static inspection of .eml headers, authentication signals (SPF/DKIM/DMARC), inert URLs, and social engineering cues."
      />

      <div className="p-3 rounded-lg border border-emerald-200 dark:border-emerald-800/60 bg-emerald-50/70 dark:bg-emerald-950/30 text-xs text-emerald-900 dark:text-emerald-200 flex items-center gap-2">
        <ShieldAlert className="w-4 h-4 shrink-0" />
        <span>Safety Guarantee: Extracted URLs and attachments are parsed strictly as inert text and are never fetched, opened, or executed.</span>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <Panel
          title="Email Headers & Body (.eml)"
          className="lg:col-span-6 space-y-3"
          headerRight={
            <label className="px-3 py-1.5 text-xs rounded-lg border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer inline-flex items-center gap-1.5">
              <Upload className="w-3.5 h-3.5" />
              <span>Load .eml</span>
              <input type="file" accept=".eml,.txt" onChange={handleEmlUpload} className="hidden" />
            </label>
          }
        >
          <textarea
            rows={12}
            value={rawEmail}
            onChange={(e) => setRawEmail(e.target.value)}
            className="w-full px-3 py-2 text-xs font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900"
          />
          <button
            onClick={runAnalysis}
            disabled={loading || !rawEmail.trim()}
            className="w-full py-2.5 px-4 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-medium inline-flex items-center justify-center gap-2 cursor-pointer"
          >
            <MailWarning className="w-4 h-4" />
            <span>{loading ? 'Inspecting Email...' : 'Analyze Email Safely'}</span>
          </button>
        </Panel>

        <Panel title="Phishing Risk & Evidence Report" className="lg:col-span-6">
          {!result ? (
            <div className="py-16 text-center text-xs text-slate-500">
              Upload an .eml file or analyze the sample email to view header auth checks, inert URL flags, and AI reasoning.
            </div>
          ) : (
            <div className="space-y-4 text-xs">
              <div className="flex items-center justify-between p-3.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#091120]">
                <div>
                  <div className="text-slate-500">Verdict</div>
                  <div className="text-base font-semibold text-red-600 dark:text-red-400">
                    {result.aiAssessment?.verdict || (result.staticSignals.staticRiskScore >= 60 ? 'Likely Phishing' : 'Suspicious')}
                  </div>
                </div>
                <div className="text-right font-mono tabular-nums">
                  <div className="text-xl font-bold">{result.staticSignals.staticRiskScore}/100</div>
                  <div className="text-slate-500">Static Risk Score</div>
                </div>
              </div>

              <div className="grid grid-cols-3 gap-2 font-mono">
                <div className="p-2 rounded border border-slate-200 dark:border-slate-800">SPF: {result.staticSignals.authHeaderSignals.spf}</div>
                <div className="p-2 rounded border border-slate-200 dark:border-slate-800">DKIM: {result.staticSignals.authHeaderSignals.dkim}</div>
                <div className="p-2 rounded border border-slate-200 dark:border-slate-800">DMARC: {result.staticSignals.authHeaderSignals.dmarc}</div>
              </div>

              <div>
                <div className="font-semibold mb-1">Extracted URLs (Inert Text Only)</div>
                {result.staticSignals.extractedUrls.length === 0 ? (
                  <p className="text-slate-500">No URLs detected.</p>
                ) : (
                  <div className="space-y-1.5">
                    {result.staticSignals.extractedUrls.map((u, i) => (
                      <div key={i} className="p-2 rounded border border-slate-200 dark:border-slate-800 font-mono break-all">
                        <div>{u.url}</div>
                        {u.flags.length > 0 && <div className="text-orange-600 dark:text-orange-400 mt-0.5">Flags: {u.flags.join(' · ')}</div>}
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {result.aiAssessment?.reasoning && (
                <div className="p-3 rounded-lg border border-slate-200 dark:border-slate-800 space-y-1">
                  <div className="font-semibold">AI Analysis Reasoning</div>
                  <p className="text-slate-700 dark:text-slate-300 leading-relaxed">{result.aiAssessment.reasoning}</p>
                </div>
              )}
              {result.aiError && <p className="text-amber-600 dark:text-amber-400">AI note: {result.aiError}</p>}
            </div>
          )}
        </Panel>
      </div>
    </div>
  );
}

export function MalwareAnalysisModule() {
  const [fileName, setFileName] = useState('suspicious_invoice_loader.ps1');
  const [textSample, setTextSample] = useState(
    'powershell -enc JABzAD0ATgBlAHcALQBPAGIAagBlAGMAdAA=\nInvoke-Expression $decoded\n# Simulated Win32 API string markers: VirtualAlloc WriteProcessMemory CreateRemoteThread'
  );
  const [result, setResult] = useState<{
    fileName: string;
    sizeBytes: number;
    sha256: string;
    md5: string;
    shannonEntropy: number;
    fileSignature: string;
    matchedYaraRules: Array<{ ruleName: string; severity: string; description: string }>;
    suspiciousImportsAndStrings: string[];
    classification: string;
    confidence: number;
    safetyNotice: string;
  } | null>(null);

  function handleFileRead(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    setFileName(file.name);
    const reader = new FileReader();
    reader.onload = async () => {
      if (reader.result instanceof ArrayBuffer) {
        const bytes = new Uint8Array(reader.result);
        let binary = '';
        for (let i = 0; i < bytes.byteLength; i++) binary += String.fromCharCode(bytes[i]);
        const base64Content = btoa(binary);
        const res = await apiFetch<{ result: typeof result }>('/malware/analyze', {
          method: 'POST',
          body: JSON.stringify({ fileName: file.name, base64Content }),
        });
        setResult(res.result);
      }
    };
    reader.readAsArrayBuffer(file);
  }

  async function analyzeSample() {
    const res = await apiFetch<{ result: typeof result }>('/malware/analyze', {
      method: 'POST',
      body: JSON.stringify({ fileName, textSample }),
    });
    setResult(res.result);
  }

  return (
    <div className="space-y-6">
      <SectionHeader
        title="Static Malware & YARA Analysis"
        subtitle="Non-executing static hash, Shannon entropy, magic-header, API import, and YARA pattern inspection."
      />

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <Panel
          title="Artifact Submission (Static Only)"
          className="lg:col-span-5 space-y-3"
          headerRight={
            <label className="px-3 py-1.5 text-xs rounded-lg border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer inline-flex items-center gap-1.5">
              <Upload className="w-3.5 h-3.5" />
              <span>Upload Artifact</span>
              <input type="file" onChange={handleFileRead} className="hidden" />
            </label>
          }
        >
          <input
            value={fileName}
            onChange={(e) => setFileName(e.target.value)}
            className="w-full px-3 py-2 text-xs font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900"
          />
          <textarea
            rows={8}
            value={textSample}
            onChange={(e) => setTextSample(e.target.value)}
            className="w-full px-3 py-2 text-xs font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900"
          />
          <button
            onClick={analyzeSample}
            className="w-full py-2.5 px-4 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-medium inline-flex items-center justify-center gap-2 cursor-pointer"
          >
            <FileSearch className="w-4 h-4" />
            <span>Run Static YARA &amp; Entropy Scan</span>
          </button>
        </Panel>

        <Panel title="Static Forensic Output" className="lg:col-span-7">
          {!result ? (
            <div className="py-16 text-center text-xs text-slate-500">
              Submit a script/sample or upload a binary (max 2 MB) to compute hashes, entropy, and YARA matches safely.
            </div>
          ) : (
            <div className="space-y-4 text-xs">
              <div className="p-3.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#091120] flex items-center justify-between">
                <div>
                  <div className="font-semibold text-sm text-slate-900 dark:text-slate-100">{result.classification}</div>
                  <div className="text-slate-500 mt-0.5">{result.fileSignature}</div>
                </div>
                <div className="text-right font-mono tabular-nums">
                  <div className="font-semibold">Entropy: {result.shannonEntropy}/8.0</div>
                  <div className="text-slate-500">Confidence: {result.confidence}%</div>
                </div>
              </div>

              <div className="space-y-1 font-mono text-[11px] bg-slate-50 dark:bg-[#091120] p-3 rounded-lg border border-slate-200 dark:border-slate-800 break-all">
                <div>SHA-256: {result.sha256}</div>
                <div>MD5: {result.md5}</div>
                <div>Size: {result.sizeBytes} bytes</div>
              </div>

              <div>
                <div className="font-semibold mb-1.5">Matched YARA Signatures ({result.matchedYaraRules.length})</div>
                <div className="space-y-2">
                  {result.matchedYaraRules.map((yr) => (
                    <div key={yr.ruleName} className="p-2.5 rounded-lg border border-slate-200 dark:border-slate-800 flex items-start justify-between gap-2">
                      <div>
                        <div className="font-mono font-semibold text-cyan-600 dark:text-cyan-400">{yr.ruleName}</div>
                        <div className="text-slate-600 dark:text-slate-300 mt-0.5">{yr.description}</div>
                      </div>
                      <SeverityIndicator severity={yr.severity} />
                    </div>
                  ))}
                </div>
              </div>

              <div className="text-[11px] text-emerald-700 dark:text-emerald-400">{result.safetyNotice}</div>
            </div>
          )}
        </Panel>
      </div>
    </div>
  );
}
